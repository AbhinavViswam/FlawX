"""Cookie flags. Task: FX-041.

FX-WEB-005 reads the `Set-Cookie` headers of the target page (`WebContext.home`), with no extra
requests (passive checks never POST, so cookies set only by e.g. `POST /login` are not seen).
One finding per cookie (fingerprint key = cookie name), listing all of its problems:

- **Secure missing.** On an HTTPS site: every cookie (high confidence for session-like cookies,
  medium for others). On a plain-HTTP target (usually local dev) only session-like cookies are
  reported, with low confidence: the flag can't take effect over HTTP, but the same code will
  ship to production, where it must be set.
- **HttpOnly missing.** High confidence for session-like cookies; low for other cookies (some are
  meant to be read by JavaScript). CSRF cookies (`csrf`/`xsrf` in the name) are exempt because the
  double-submit pattern needs JavaScript to read them.
- **SameSite** missing or invalid (medium confidence for session cookies, low otherwise);
  `SameSite=None` without `Secure` is always reported with high confidence (browsers reject such
  cookies). `SameSite=None` with `Secure` on a session cookie is reported with low confidence.
- **Domain too broad.** `Domain=` set to a parent domain of the host (the cookie is then sent to
  every sibling subdomain).

Cookies being deleted (`Max-Age<=0` or an `Expires` in the past) are skipped. Severity is medium
for session-like cookies and low for others. Cookie **values are never stored**: the evidence is
the Set-Cookie line with the value masked by `flawx.core.redact.mask`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from flawx.checks.web.base import WebContext, register, url_finding
from flawx.core.redact import mask
from flawx.models import Category, Confidence, Finding, Severity

_SESSION_NAME = re.compile(
    r"sess|sid|token|auth|jwt|login|remember|access|refresh|identity|credential|user_?id", re.I
)
_CSRF_NAME = re.compile(r"csrf|xsrf", re.I)
_SAMESITE_VALUES = {"strict", "lax", "none"}
_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
SESSION_REF = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies"
)
MDN_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"


@dataclass
class Cookie:
    name: str
    value: str
    attributes: dict[str, str] = field(default_factory=dict)  # lowercased name -> raw value
    order: list[tuple[str, str]] = field(default_factory=list)  # original names, for evidence

    @property
    def secure(self) -> bool:
        return "secure" in self.attributes

    @property
    def httponly(self) -> bool:
        return "httponly" in self.attributes


def parse_set_cookie(line: str) -> Cookie | None:
    """`sid=abc; Path=/; HttpOnly` -> Cookie. None if there is no `name=value` pair."""
    parts = line.split(";")
    name, sep, value = parts[0].partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    cookie = Cookie(name=name, value=value.strip())
    for part in parts[1:]:
        attr, _, attr_value = part.partition("=")
        attr = attr.strip()
        if not attr:
            continue
        cookie.attributes.setdefault(attr.lower(), attr_value.strip())
        cookie.order.append((attr, attr_value.strip()))
    return cookie


def is_session_like(name: str) -> bool:
    return bool(_SESSION_NAME.search(name)) and not _CSRF_NAME.search(name)


def masked_line(cookie: Cookie) -> str:
    """The Set-Cookie line rebuilt with the cookie value masked."""
    parts = [f"{cookie.name}={mask(cookie.value)}"]
    parts += [f"{name}={value}" if value else name for name, value in cookie.order]
    return "; ".join(parts)


def _is_deletion(cookie: Cookie) -> bool:
    max_age = cookie.attributes.get("max-age")
    if max_age is not None:
        try:
            return int(max_age) <= 0
        except ValueError:
            pass
    expires = cookie.attributes.get("expires")
    if expires:
        try:
            when = parsedate_to_datetime(expires)
        except (TypeError, ValueError):
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return when < datetime.now(UTC)
    return False


def _broad_domain(domain: str, host: str) -> bool:
    domain = domain.strip().lstrip(".").lower()
    if not domain or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False  # Domain= on an IP host is ignored by browsers
    except ValueError:
        pass
    return domain != host and host.endswith("." + domain)


def cookie_problems(cookie: Cookie, *, https: bool, host: str) -> list[tuple[str, Confidence]]:
    """Problems with one cookie, each with how sure we are."""
    session = is_session_like(cookie.name)
    problems: list[tuple[str, Confidence]] = []
    if not cookie.secure:
        if https:
            problems.append(
                (
                    "no Secure flag (the cookie can leak over plain HTTP)",
                    Confidence.HIGH if session else Confidence.MEDIUM,
                )
            )
        elif session:
            problems.append(
                (
                    "no Secure flag (fine on local HTTP, but it must be set in production)",
                    Confidence.LOW,
                )
            )
    if not cookie.httponly and not _CSRF_NAME.search(cookie.name):
        problems.append(
            (
                "no HttpOnly flag (JavaScript, including injected XSS code, can read it)",
                Confidence.HIGH if session else Confidence.LOW,
            )
        )
    samesite = cookie.attributes.get("samesite")
    samesite_value = samesite.lower() if samesite is not None else None
    if samesite_value == "none" and not cookie.secure:
        problems.append(
            ("SameSite=None without Secure (browsers reject or ignore it)", Confidence.HIGH)
        )
    elif samesite_value == "none" and session:
        problems.append(
            (
                "SameSite=None (sent on cross-site requests, so CSRF protection matters)",
                Confidence.LOW,
            )
        )
    elif samesite_value not in _SAMESITE_VALUES:
        what = "no SameSite attribute" if samesite is None else f"invalid SameSite={samesite}"
        problems.append(
            (
                f"{what} (the cookie may be sent on cross-site requests)",
                Confidence.MEDIUM if session else Confidence.LOW,
            )
        )
    domain = cookie.attributes.get("domain", "")
    if _broad_domain(domain, host):
        problems.append(
            (
                f"Domain={domain} is a parent of {host} (sent to every sibling subdomain)",
                Confidence.MEDIUM if session else Confidence.LOW,
            )
        )
    return problems


@register("cookies")
def check_cookies(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    parts = urlsplit(page.url)
    https = parts.scheme.lower() == "https"
    host = (parts.hostname or "").lower()
    findings: list[Finding] = []
    seen: set[str] = set()
    for line in page.headers.get_list("set-cookie"):
        cookie = parse_set_cookie(line)
        if cookie is None or cookie.name in seen or _is_deletion(cookie):
            continue
        seen.add(cookie.name)
        problems = cookie_problems(cookie, https=https, host=host)
        if not problems:
            continue
        session = is_session_like(cookie.name)
        confidence = max((c for _, c in problems), key=_RANK.__getitem__)
        kind = "Session cookie" if session else "Cookie"
        findings.append(
            url_finding(
                "FX-WEB-005",
                page.url,
                f"cookie:{cookie.name}",
                title=f"{kind} `{cookie.name}` is missing security attributes",
                description=(
                    f"The cookie `{cookie.name}` set by this page has weak attributes: "
                    + "; ".join(p for p, _ in problems)
                    + ". "
                    + (
                        "It looks like a session or auth cookie, so stealing or replaying it "
                        "can mean taking over a user's account."
                        if session
                        else "Check whether it holds anything sensitive."
                    )
                ),
                severity=Severity.MEDIUM if session else Severity.LOW,
                category=Category.SESSION,
                cwe=[614, 1004, 1275],
                owasp=["A05:2021", "A07:2021"],
                remediation=(
                    "Set session cookies with `Secure; HttpOnly; SameSite=Lax` (or Strict) and "
                    "no `Domain` attribute (host-only), ideally with the `__Host-` name prefix. "
                    "In Express: `cookie: { secure: true, httpOnly: true, sameSite: 'lax' }` "
                    "for express-session, or the same options in `res.cookie()`."
                ),
                evidence=f"Set-Cookie: {masked_line(cookie)}"[:500],
                confidence=confidence,
                references=[SESSION_REF, MDN_REF],
                parameter=cookie.name,
            )
        )
    return findings
