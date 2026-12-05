"""CORS misconfiguration probes. Task: FX-043.

FX-WEB-008 sends at most 3 ordinary GET requests to the target page, each with a probe `Origin`
header (no preflight: a GET with `Origin` already shows the server's allow-list logic):

1. an attacker origin, `https://flawx-cors-probe.example`;
2. the `null` origin (sandboxed iframes, `file://` pages);
3. a prefix trick, `https://<host>.flawx-cors-probe.example`, which catches allow-lists that only
   check that the origin *starts with* the real host (skipped when probe 1 is already reflected).

Reported:
- the probe origin (or `null`) is reflected in `Access-Control-Allow-Origin`: **high** with
  `Access-Control-Allow-Credentials: true` (any site can read users' authenticated responses),
  **medium** with lower confidence without credentials (only public data is exposed);
- `Access-Control-Allow-Origin: *` together with `Allow-Credentials: true`: **low** (browsers
  refuse this combination, so it is a broken configuration rather than an exploitable one).

Not reported: `ACAO: *` without credentials (a normal setting for public APIs) and a fixed
allow-list that doesn't echo our probes.
"""

from __future__ import annotations

import logging

import httpx

from flawx.checks.web.base import Page, WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

PROBE_DOMAIN = "flawx-cors-probe.example"
ATTACKER_ORIGIN = f"https://{PROBE_DOMAIN}"
CORS_REFS = [
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/"
    "07-Testing_Cross_Origin_Resource_Sharing",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
]
REMEDIATION = (
    "Only allow a fixed list of trusted origins and compare the full origin exactly "
    "(scheme + host + port), never by prefix, suffix or regex without anchors. Never allow "
    "`null`. Don't combine a dynamic origin with credentials. In Express: "
    "`cors({ origin: ['https://app.example.com'], credentials: true })` instead of "
    "`origin: true`."
)


def _cors_headers(page: Page) -> tuple[str, bool]:
    acao = page.headers.get("access-control-allow-origin", "").strip()
    acac = page.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    return acao, acac


def _evidence(origin: str, page: Page) -> str:
    acao = page.headers.get("access-control-allow-origin", "(missing)")
    acac = page.headers.get("access-control-allow-credentials", "(missing)")
    return (
        f"Origin: {origin} -> Access-Control-Allow-Origin: {acao}; "
        f"Access-Control-Allow-Credentials: {acac}"
    )[:500]


def _reflection(kind: str, origin: str, page: Page, credentials: bool, url: str) -> Finding:
    what = {
        "any": "reflects any Origin",
        "null": "allows the `null` Origin",
        "prefix": "trusts origins that merely start with its own host name",
    }[kind]
    exposure = (
        "Because it also sends `Access-Control-Allow-Credentials: true`, a malicious website a "
        "logged-in user visits can read their authenticated responses (personal data, CSRF "
        "tokens, API results) with the user's cookies."
        if credentials
        else "Without credentials, other sites can read only what an anonymous visitor sees, "
        "but this allow-list logic becomes exploitable as soon as credentials are enabled."
    )
    null_note = (
        " Any site can send `Origin: null` from a sandboxed iframe." if kind == "null" else ""
    )
    return url_finding(
        "FX-WEB-008",
        url,
        f"cors:{kind}",
        title=f"CORS {what}" + (" with credentials" if credentials else ""),
        description=(
            f"The server answered a request from `{origin}` by allowing that origin in "
            f"Access-Control-Allow-Origin.{null_note} {exposure}"
        ),
        severity=Severity.HIGH if credentials else Severity.MEDIUM,
        category=Category.CORS,
        cwe=[942, 346],
        owasp=["A05:2021", "A01:2021"],
        remediation=REMEDIATION,
        evidence=_evidence(origin, page),
        confidence=Confidence.HIGH if credentials else Confidence.MEDIUM,
        references=CORS_REFS,
    )


@register("cors")
def check_cors(ctx: WebContext) -> list[Finding]:
    url = ctx.home.url
    host = ctx.client.host or "localhost"
    probes = [
        ("any", ATTACKER_ORIGIN),
        ("null", "null"),
        ("prefix", f"https://{host}.{PROBE_DOMAIN}"),
    ]
    findings: list[Finding] = []
    wildcard_reported = False
    any_reflected = False
    last_error: httpx.HTTPError | None = None
    answered = 0
    for kind, origin in probes:
        if kind == "prefix" and any_reflected:
            continue  # already reflects everything; the prefix trick adds nothing
        try:
            page = ctx.client.get(url, headers={"Origin": origin})
        except httpx.HTTPError as exc:
            log.warning("CORS probe %s on %s failed: %s", origin, url, exc)
            last_error = exc
            continue
        answered += 1
        acao, credentials = _cors_headers(page)
        if acao == "*" and credentials and not wildcard_reported:
            wildcard_reported = True
            findings.append(
                url_finding(
                    "FX-WEB-008",
                    url,
                    "cors:wildcard-credentials",
                    title="CORS wildcard combined with credentials",
                    description=(
                        "The server sends `Access-Control-Allow-Origin: *` together with "
                        "`Access-Control-Allow-Credentials: true`. Browsers refuse this "
                        "combination, so it is a broken configuration; it often means someone "
                        "tried to allow every origin with cookies, and a later 'fix' that "
                        "reflects the Origin would make it exploitable."
                    ),
                    severity=Severity.LOW,
                    category=Category.CORS,
                    cwe=[942],
                    owasp=["A05:2021"],
                    remediation=REMEDIATION,
                    evidence=_evidence(origin, page),
                    references=CORS_REFS,
                )
            )
        elif acao.lower() == origin.lower():
            any_reflected = any_reflected or kind == "any"
            findings.append(_reflection(kind, origin, page, credentials, url))
    if answered == 0 and last_error is not None:
        raise last_error
    return findings
