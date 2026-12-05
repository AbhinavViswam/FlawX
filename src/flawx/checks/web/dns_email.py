"""DNS / e-mail hygiene + security.txt. Task: FX-045. Profile S (standard and deep scans).

All three checks are skipped for local (loopback/private) targets. The DNS checks are also
skipped when the target host is an IP literal.

Domain heuristic (no public-suffix list): the host is lowercased, a trailing dot and a leading
`www.` are dropped, and the *registrable* domain is taken as the last two labels, or the last
three when the second-to-last label is a common second-level label under a two-letter ccTLD
(`example.co.uk`, `example.com.au`). So `app.example.com` is checked as `example.com`. Hosts
with fewer than two labels are skipped.

- FX-WEB-021 (low): TXT lookups for `<domain>` and `_dmarc.<domain>`. Reports a missing SPF
  record, several SPF records (a permerror), an SPF policy ending in `+all`/`all`/`?all`, a
  missing DMARC record and DMARC `p=none`. One finding per problem.
- FX-WEB-022 (info): no CAA record on `<domain>`.
- FX-WEB-024 (info): `GET /.well-known/security.txt` (RFC 9116) is not a 200 text response with a
  `Contact:` field.

DNS lookups use dnspython through the injectable `LOOKUP` function (timeout `DNS_TIMEOUT_S`);
each lookup spends one request from the scan's budget. A lookup that fails (timeout, no
nameservers) is logged and produces no finding; NXDOMAIN / no answer means "no record".
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Callable
from urllib.parse import urlsplit

import dns.exception
import dns.rdatatype
import dns.resolver
import httpx

from flawx.checks.web.base import WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

DNS_TIMEOUT_S = 5.0
_CC_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go"}
_CONTACT = re.compile(r"^\s*contact\s*:\s*\S", re.I | re.M)
EMAIL_REF = "https://www.cloudflare.com/learning/email-security/dmarc-dkim-spf/"
CAA_REF = "https://letsencrypt.org/docs/caa/"
SECURITY_TXT_REF = "https://securitytxt.org/"


class DnsLookupError(Exception):
    """The lookup couldn't be answered (timeout, no nameservers...): not the same as 'no record'."""


LookupFn = Callable[[str, str], list[str]]


def dns_lookup(name: str, rdtype: str) -> list[str]:
    """Records of `rdtype` for `name` as text (TXT strings joined). [] for NXDOMAIN/no answer."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT_S
    resolver.timeout = DNS_TIMEOUT_S
    try:
        answer = resolver.resolve(name, rdtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"{rdtype} {name}: {exc}") from exc
    records: list[str] = []
    for rdata in answer:
        if rdata.rdtype == dns.rdatatype.TXT:
            records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        else:
            records.append(rdata.to_text())
    return records


# Tests replace this with a fake; the unit tests never send a DNS query.
LOOKUP: LookupFn = dns_lookup


def registrable_domain(host: str) -> str | None:
    """`www.app.example.co.uk` -> `example.co.uk`; None for IP literals and single labels."""
    host = host.strip().strip("[]").lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host.startswith("www."):
        host = host[4:]
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _CC_SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _domain(ctx: WebContext) -> str | None:
    if not ctx.runs("S") or ctx.local:
        return None
    return registrable_domain(urlsplit(ctx.home.url).hostname or "")


def _lookup(ctx: WebContext, name: str, rdtype: str) -> list[str] | None:
    """One budgeted lookup; None when it failed (so the caller reports nothing)."""
    ctx.client.budget.acquire()
    try:
        return LOOKUP(name, rdtype)
    except DnsLookupError as exc:
        log.warning("DNS lookup failed: %s", exc)
        return None


def _email_finding(ctx: WebContext, domain: str, key: str, title: str, evidence: str) -> Finding:
    return url_finding(
        "FX-WEB-021",
        ctx.home.url,
        f"{domain}:{key}",
        title=f"{title} ({domain})",
        description=(
            "SPF and DMARC let receiving mail servers reject e-mail that pretends to come from "
            f"{domain}. Without a strict policy, attackers can send phishing mail from "
            "addresses at your domain that look genuine to your users."
        ),
        severity=Severity.LOW,
        category=Category.CONFIG,
        cwe=[290],
        owasp=["A05:2021"],
        remediation=(
            f"Publish one SPF TXT record on {domain} that lists your senders and ends in `-all` "
            "(or `~all`), e.g. `v=spf1 include:_spf.example-mail.com -all` (`v=spf1 -all` if the "
            f"domain sends no mail), and a DMARC record on _dmarc.{domain}, e.g. "
            "`v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>`, moving to `p=reject`."
        ),
        evidence=evidence,
        confidence=Confidence.HIGH,
        references=[EMAIL_REF, "https://dmarc.org/overview/"],
    )


@register("email-auth")
def check_email_auth(ctx: WebContext) -> list[Finding]:
    domain = _domain(ctx)
    if domain is None:
        return []
    findings: list[Finding] = []
    txt = _lookup(ctx, domain, "TXT")
    if txt is not None:
        spf = [r for r in txt if r.strip().lower().startswith("v=spf1")]
        if not spf:
            findings.append(
                _email_finding(
                    ctx, domain, "spf:missing", "No SPF record", f"TXT {domain}: no v=spf1"
                )
            )
        elif len(spf) > 1:
            findings.append(
                _email_finding(
                    ctx,
                    domain,
                    "spf:multiple",
                    "Several SPF records (SPF fails with a permerror)",
                    f"TXT {domain}: " + " | ".join(spf),
                )
            )
        else:
            tokens = spf[0].lower().split()
            last = tokens[-1] if tokens else ""
            if last in ("+all", "all", "?all"):
                findings.append(
                    _email_finding(
                        ctx,
                        domain,
                        f"spf:weak:{last}",
                        f"SPF policy ends in `{last}` (allows any sender)",
                        f"TXT {domain}: {spf[0]}",
                    )
                )
    dmarc_name = f"_dmarc.{domain}"
    dmarc_txt = _lookup(ctx, dmarc_name, "TXT")
    if dmarc_txt is not None:
        dmarc = [r for r in dmarc_txt if r.strip().lower().startswith("v=dmarc1")]
        if not dmarc:
            findings.append(
                _email_finding(
                    ctx, domain, "dmarc:missing", "No DMARC record", f"TXT {dmarc_name}: none"
                )
            )
        else:
            tags = {}
            for part in dmarc[0].split(";"):
                name, sep, value = part.partition("=")
                if sep:
                    tags[name.strip().lower()] = value.strip().lower()
            if tags.get("p", "none") == "none":
                findings.append(
                    _email_finding(
                        ctx,
                        domain,
                        "dmarc:none",
                        "DMARC policy is p=none (monitoring only)",
                        f"TXT {dmarc_name}: {dmarc[0]}",
                    )
                )
    return findings


@register("caa")
def check_caa(ctx: WebContext) -> list[Finding]:
    domain = _domain(ctx)
    if domain is None:
        return []
    caa = _lookup(ctx, domain, "CAA")
    if caa is None or caa:
        return []
    return [
        url_finding(
            "FX-WEB-022",
            ctx.home.url,
            f"{domain}:caa:missing",
            title=f"No CAA record ({domain})",
            description=(
                "A CAA record lists the certificate authorities allowed to issue certificates "
                f"for {domain}. Without one, any CA may issue, which makes a mis-issued "
                "certificate easier to obtain."
            ),
            severity=Severity.INFO,
            category=Category.CONFIG,
            cwe=[295],
            owasp=["A05:2021"],
            remediation=(
                "Add a CAA record for the CA you use, e.g. "
                f'`{domain}. CAA 0 issue "letsencrypt.org"`'
                ' (plus `0 iodef "mailto:security@<domain>"` for reports).'
            ),
            evidence=f"CAA {domain}: no records",
            references=[CAA_REF],
        )
    ]


@register("security-txt")
def check_security_txt(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S") or ctx.local:
        return []
    url = ctx.url("/.well-known/security.txt")
    try:
        page = ctx.client.get(url)
    except httpx.HTTPError as exc:
        log.info("FX-WEB-024: could not fetch %s: %s", url, exc)
        return []
    content_type = page.headers.get("content-type", "").lower()
    if page.status == 200 and "html" not in content_type and _CONTACT.search(page.text):
        return []
    if page.status != 200:
        evidence = f"GET {url} -> HTTP {page.status}"
    else:
        evidence = f"GET {url} -> HTTP 200 ({content_type or 'no content-type'}) without Contact:"
    return [
        url_finding(
            "FX-WEB-024",
            url,
            "security-txt:missing",
            title="No security.txt",
            description=(
                "A /.well-known/security.txt file (RFC 9116) tells security researchers how to "
                "report vulnerabilities. Without it, reports may never reach you."
            ),
            severity=Severity.INFO,
            category=Category.CONFIG,
            cwe=[1059],
            owasp=["A05:2021"],
            remediation=(
                "Serve /.well-known/security.txt as text/plain with at least `Contact:` "
                "(mailto: or https: URL) and `Expires:` fields."
            ),
            evidence=evidence,
            references=[SECURITY_TXT_REF, "https://www.rfc-editor.org/rfc/rfc9116"],
        )
    ]
