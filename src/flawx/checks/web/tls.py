"""HTTPS redirect + TLS certificate/protocol checks. Task: FX-042.

(FX-WEB-002 HSTS lives in `headers.py`, it only reads the home page's headers.)

- FX-WEB-006 (medium, Q): plain HTTP is not redirected to HTTPS.
  - `https://` target on the default port: GET the `http://` equivalent of the home URL. Fine if
    the final URL is https (the client follows same-host http→https redirects) or the response
    redirects to any https URL (e.g. another host). A connection error means port 80 isn't
    served, which is also fine.
  - `http://` target on a public host: the home page itself is served over plain HTTP (unless it
    already redirected to https).
  - Skipped for local (loopback/private) targets, where dev servers are expected to be plain HTTP,
    and for https on a non-default port (no obvious http equivalent).
- FX-WEB-007 (Q): only for an https home URL. Opens TLS connections with the stdlib `ssl`
  module and does the **handshake only** (no HTTP bytes are sent). Each connection spends one
  request from the budget; timeouts are `CONNECT_TIMEOUT_S`.
  - Certificate (public targets only; local dev certificates are usually self-signed on
    purpose): a verifying handshake reports an expired certificate, a self-signed/untrusted
    chain or a hostname mismatch (high). If the certificate is valid, it is reported when it
    expires within `EXPIRY_WARNING_DAYS` (medium). After a hostname mismatch a second handshake
    without hostname checking looks for further chain/expiry problems.
  - Protocol (public and local targets): a handshake restricted to TLS 1.0-1.1 (high when it
    succeeds). Many OpenSSL builds can't offer these versions at all; then the protocol is
    "not testable", which is logged and never reported as a finding.
"""

from __future__ import annotations

import logging
import socket
import ssl
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from flawx.checks.web.base import WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

CONNECT_TIMEOUT_S = 10.0
EXPIRY_WARNING_DAYS = 30
TLS_REF = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
HSTS_REF = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"
)
MOZILLA_REF = "https://wiki.mozilla.org/Security/Server_Side_TLS"

# OpenSSL X509_V_ERR_* codes (ssl.SSLCertVerificationError.verify_code)
_EXPIRED = 10
_NOT_YET_VALID = 9
_SELF_SIGNED = {18, 19}
_UNTRUSTED = {2, 20, 21, 27}
_HOSTNAME_MISMATCH = 62


@dataclass(frozen=True)
class Handshake:
    """What a completed TLS handshake told us."""

    version: str | None
    cert: dict[str, Any] = field(default_factory=dict)  # getpeercert(); empty if not verified


HandshakeFn = Callable[[str, int, ssl.SSLContext, float], Handshake]


def tls_handshake(host: str, port: int, context: ssl.SSLContext, timeout: float) -> Handshake:
    """Connect, complete the TLS handshake and close. Raises ssl.SSLError / OSError."""
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls,
    ):
        return Handshake(tls.version(), dict(tls.getpeercert() or {}))


# Tests replace this with a fake; nothing in the unit tests opens a real socket.
HANDSHAKE: HandshakeFn = tls_handshake


def verifying_context(*, check_hostname: bool = True) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = check_hostname
    return context


def legacy_context() -> ssl.SSLContext | None:
    """A context offering only TLS 1.0/1.1, or None if this OpenSSL can't offer them."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError):
        return None
    return context


def http_equivalent(url: str) -> str | None:
    """`https://host[:443]/p` -> `http://host/p`; None for other ports/schemes."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.port not in (None, 443) or not parts.hostname:
        return None
    host = parts.hostname
    netloc = f"[{host}]" if ":" in host else host
    return urlunsplit(("http", netloc, parts.path or "/", parts.query, ""))


def _redirects_to_https(status: int, location: str | None) -> bool:
    return 300 <= status < 400 and (location or "").lower().startswith("https://")


def _redirect_finding(url: str, key: str, title: str, evidence: str) -> Finding:
    return url_finding(
        "FX-WEB-006",
        url,
        key,
        title=title,
        description=(
            "Visitors who type the address or follow an old http:// link use an unencrypted "
            "connection, so anyone on the network can read and change the traffic (passwords, "
            "session cookies, injected scripts)."
        ),
        severity=Severity.MEDIUM,
        category=Category.TLS,
        cwe=[319],
        owasp=["A02:2021", "A05:2021"],
        remediation=(
            "Serve the site over HTTPS and answer every plain-HTTP request with a permanent "
            "redirect (301/308) to the https:// URL, then add HSTS so browsers skip HTTP entirely."
        ),
        evidence=evidence,
        references=[HSTS_REF, TLS_REF],
    )


@register("https-redirect")
def check_https_redirect(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("Q") or ctx.local:
        return []
    home = ctx.home
    if home.url.lower().startswith("https://"):
        http_url = http_equivalent(home.url)
        if http_url is None:
            return []
        try:
            page = ctx.client.request("GET", http_url)
        except httpx.HTTPError as exc:
            log.info(
                "FX-WEB-006: %s not reachable over HTTP (%s); nothing to redirect", http_url, exc
            )
            return []
        if page.url.lower().startswith("https://"):
            return []
        if _redirects_to_https(page.status, page.headers.get("location")):
            return []
        return [
            _redirect_finding(
                http_url,
                "http-no-redirect",
                "HTTP does not redirect to HTTPS",
                f"GET {http_url} -> HTTP {page.status}"
                + (f", Location: {page.headers['location']}" if "location" in page.headers else "")
                + " (no redirect to https://)",
            )
        ]
    if _redirects_to_https(home.status, home.headers.get("location")):
        return []
    return [
        _redirect_finding(
            home.url,
            "plain-http",
            "Site is served over plain HTTP",
            f"GET {home.url} -> HTTP {home.status} over http:// (no redirect to https://)",
        )
    ]


def _tls_finding(
    url: str,
    key: str,
    *,
    title: str,
    description: str,
    remediation: str,
    evidence: str,
    severity: Severity = Severity.HIGH,
    cwe: list[int] | None = None,
) -> Finding:
    return url_finding(
        "FX-WEB-007",
        url,
        key,
        title=title,
        description=description,
        severity=severity,
        category=Category.TLS,
        cwe=cwe or [295],
        owasp=["A02:2021", "A05:2021"],
        remediation=remediation,
        evidence=evidence,
        confidence=Confidence.HIGH,
        references=[TLS_REF, MOZILLA_REF],
    )


def _verify_error_findings(url: str, host: str, exc: ssl.SSLCertVerificationError) -> list[Finding]:
    code = exc.verify_code
    message = exc.verify_message or str(exc)
    evidence = f"TLS handshake with {host}: certificate verify failed ({code}: {message})"
    renew = "Renew the certificate (e.g. with Let's Encrypt / certbot, which renews automatically)."
    if code == _EXPIRED:
        return [
            _tls_finding(
                url,
                "cert:expired",
                title="TLS certificate has expired",
                description=(
                    "Browsers show a full-page warning for an expired certificate. Users who click "
                    "through can no longer tell the real site from an impostor."
                ),
                remediation=renew,
                evidence=evidence,
                cwe=[298, 295],
            )
        ]
    if code == _HOSTNAME_MISMATCH:
        return [
            _tls_finding(
                url,
                "cert:hostname-mismatch",
                title="TLS certificate does not match the host name",
                description=(
                    f"The certificate isn't valid for {host}, so browsers warn and refuse the "
                    "connection, and users get trained to click through certificate warnings."
                ),
                remediation=(
                    f"Use a certificate whose Subject Alternative Names include {host} "
                    "(or a matching wildcard)."
                ),
                evidence=evidence,
                cwe=[297, 295],
            )
        ]
    if code in _SELF_SIGNED or code in _UNTRUSTED or code == _NOT_YET_VALID:
        kind = "self-signed" if code in _SELF_SIGNED else "untrusted"
        return [
            _tls_finding(
                url,
                f"cert:{kind}",
                title=(
                    "TLS certificate is self-signed"
                    if kind == "self-signed"
                    else "TLS certificate chain is not trusted"
                ),
                description=(
                    "The certificate doesn't chain to a trusted certificate authority (or the "
                    "server doesn't send the intermediate certificates), so clients can't verify "
                    "they are talking to the real server."
                ),
                remediation=(
                    "Use a certificate from a public CA (e.g. Let's Encrypt) and configure the "
                    "server to send the full chain (leaf + intermediates)."
                ),
                evidence=evidence,
            )
        ]
    return [
        _tls_finding(
            url,
            f"cert:verify-failed:{code}",
            title="TLS certificate could not be verified",
            description="Certificate verification failed, so clients can't trust the connection.",
            remediation=(
                "Check the certificate and chain with an SSL test tool and replace or reconfigure "
                "it."
            ),
            evidence=evidence,
        )
    ]


def _expiry_findings(url: str, host: str, cert: dict[str, Any], now: float) -> list[Finding]:
    not_after = cert.get("notAfter")
    if not isinstance(not_after, str):
        return []
    try:
        expires = ssl.cert_time_to_seconds(not_after)
    except ValueError:
        log.warning("FX-WEB-007: unparseable notAfter %r for %s", not_after, host)
        return []
    days = (expires - now) / 86400
    if days < 0:
        return [
            _tls_finding(
                url,
                "cert:expired",
                title="TLS certificate has expired",
                description="Browsers show a full-page warning for an expired certificate.",
                remediation="Renew the certificate.",
                evidence=f"{host}: notAfter {not_after}",
                cwe=[298, 295],
            )
        ]
    if days > EXPIRY_WARNING_DAYS:
        return []
    return [
        _tls_finding(
            url,
            "cert:expiring",
            title=f"TLS certificate expires in {int(days)} day(s)",
            description=(
                "The certificate is about to expire; once it does, browsers will block the site "
                "with a security warning."
            ),
            remediation=(
                "Renew the certificate now and automate renewal (certbot / your CA's ACME client) "
                "with monitoring of the expiry date."
            ),
            evidence=f"{host}: notAfter {not_after}",
            severity=Severity.MEDIUM,
        )
    ]


def _certificate_findings(
    url: str, host: str, port: int, handshake: HandshakeFn, now: float, ctx: WebContext
) -> list[Finding]:
    ctx.client.budget.acquire()
    try:
        result = handshake(host, port, verifying_context(), CONNECT_TIMEOUT_S)
    except ssl.SSLCertVerificationError as exc:
        findings = _verify_error_findings(url, host, exc)
        if exc.verify_code != _HOSTNAME_MISMATCH:
            return findings
        # The hostname check can hide chain/expiry problems: look again without it.
        ctx.client.budget.acquire()
        try:
            again = handshake(
                host, port, verifying_context(check_hostname=False), CONNECT_TIMEOUT_S
            )
        except ssl.SSLCertVerificationError as second:
            return findings + _verify_error_findings(url, host, second)
        except (ssl.SSLError, OSError) as second:
            log.info("FX-WEB-007: second handshake with %s failed: %s", host, second)
            return findings
        return findings + _expiry_findings(url, host, again.cert, now)
    except (ssl.SSLError, OSError) as exc:
        log.warning("FX-WEB-007: TLS handshake with %s:%d failed: %s", host, port, exc)
        return []
    return _expiry_findings(url, host, result.cert, now)


def _legacy_protocol_findings(
    url: str, host: str, port: int, handshake: HandshakeFn, ctx: WebContext
) -> list[Finding]:
    context = legacy_context()
    if context is None:
        log.info("FX-WEB-007: this OpenSSL can't offer TLS 1.0/1.1; old protocols not tested")
        return []
    ctx.client.budget.acquire()
    try:
        result = handshake(host, port, context, CONNECT_TIMEOUT_S)
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper().replace(" ", "_"):
            log.info("FX-WEB-007: TLS 1.0/1.1 not testable with this OpenSSL (%s)", exc)
        return []  # the server refused TLS 1.0/1.1 (the good case)
    except OSError as exc:
        log.info("FX-WEB-007: TLS 1.0/1.1 probe of %s failed: %s", host, exc)
        return []
    version = result.version or "TLSv1/TLSv1.1"
    if version not in ("TLSv1", "TLSv1.1"):
        return []  # shouldn't happen with a capped context, but never report a modern version
    return [
        _tls_finding(
            url,
            f"protocol:{version}",
            title=f"Server accepts the deprecated protocol {version}",
            description=(
                "TLS 1.0 and 1.1 are deprecated (RFC 8996): they rely on weak hashes and ciphers "
                "and have known attacks (BEAST, POODLE-style downgrades). Modern browsers have "
                "dropped them."
            ),
            remediation=(
                "Allow only TLS 1.2 and 1.3 (nginx: `ssl_protocols TLSv1.2 TLSv1.3;`, Node: "
                "`minVersion: 'TLSv1.2'`)."
            ),
            evidence=f"handshake with {host}:{port} succeeded using {version}",
            cwe=[326, 327],
        )
    ]


@register("tls")
def check_tls(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("Q"):
        return []
    parts = urlsplit(ctx.home.url)
    if parts.scheme != "https" or not parts.hostname:
        return []
    host = parts.hostname
    port = parts.port or 443
    url = urlunsplit(("https", parts.netloc, "/", "", ""))
    findings: list[Finding] = []
    if not ctx.local:
        findings += _certificate_findings(url, host, port, HANDSHAKE, time.time(), ctx)
    findings += _legacy_protocol_findings(url, host, port, HANDSHAKE, ctx)
    return findings
