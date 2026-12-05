"""Security headers + CSP quality analysis. Task: FX-040.

All checks read the headers of the target page (`WebContext.home`), with no extra requests.

- FX-WEB-001 (medium): no Content-Security-Policy, or a weak one: script sources allow
  `'unsafe-inline'` (without a nonce/hash) or `'unsafe-eval'`, wildcard or scheme-only sources
  (`*`, `https:`, `http:`, `data:`), no `object-src 'none'`, no `base-uri`. A Report-Only policy
  alone doesn't count as protection.
- FX-WEB-002 (medium, HTTPS only): no `Strict-Transport-Security` or `max-age` under 180 days.
- FX-WEB-003 (medium): no clickjacking protection (`X-Frame-Options` DENY/SAMEORIGIN or CSP
  `frame-ancestors`). Only checked on HTML pages.
- FX-WEB-004 (low): missing `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`.
- FX-WEB-012 (info): version banners in `Server`, `X-Powered-By`, `X-AspNet-Version`,
  `X-AspNetMvc-Version`, `X-Generator`.
"""

from __future__ import annotations

import re

from flawx.checks.web.base import WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
_VERSION = re.compile(r"\d+(\.\d+)+")
_NONCE_OR_HASH = re.compile(r"^'(nonce-|sha256-|sha384-|sha512-)", re.I)
BANNER_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)
CSP_REF = "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"
HEADERS_REF = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"


def parse_csp(value: str) -> dict[str, list[str]]:
    """`default-src 'self'; script-src a b` -> {"default-src": ["'self'"], "script-src": [...]}.

    Directive names are lowercased; the first occurrence wins (as in browsers).
    """
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), tokens[1:])
    return directives


def csp_problems(directives: dict[str, list[str]]) -> list[str]:
    """Human-readable weaknesses of a CSP (empty list = no problems found)."""
    problems: list[str] = []
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        problems.append("no script-src or default-src, so scripts can load from anywhere")
    else:
        lowered = [s.lower() for s in script]
        has_nonce_or_hash = any(_NONCE_OR_HASH.match(s) for s in script)
        strict_dynamic = "'strict-dynamic'" in lowered
        if "'unsafe-inline'" in lowered and not has_nonce_or_hash:
            problems.append("scripts allow 'unsafe-inline' (inline scripts, so XSS still works)")
        if "'unsafe-eval'" in lowered:
            problems.append("scripts allow 'unsafe-eval' (eval and new Function)")
        wide = [s for s in script if s in ("*", "http:", "https:", "data:", "blob:")]
        if wide and not strict_dynamic:
            problems.append(f"scripts may load from {', '.join(wide)} (any site)")
    object_src = directives.get("object-src", directives.get("default-src"))
    if object_src is None or [s.lower() for s in object_src] != ["'none'"]:
        problems.append("object-src is not 'none' (plugins/<object> can run code)")
    if "base-uri" not in directives:
        problems.append("no base-uri (an injected <base> tag can hijack relative script URLs)")
    return problems


@register("csp")
def check_csp(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    value = page.headers.get("content-security-policy")
    if not value:
        report_only = bool(page.headers.get("content-security-policy-report-only"))
        return [
            url_finding(
                "FX-WEB-001",
                page.url,
                "csp:missing",
                title="No Content-Security-Policy",
                description=(
                    "Without a CSP the browser runs any script that gets into the page, so one "
                    "XSS bug is enough to take over users' sessions."
                    + (
                        " A Report-Only policy is set, but it only reports and doesn't block."
                        if report_only
                        else ""
                    )
                ),
                severity=Severity.MEDIUM,
                category=Category.HEADERS,
                cwe=[693],
                owasp=["A05:2021"],
                remediation=(
                    "Send a Content-Security-Policy, e.g. `default-src 'self'; script-src 'self' "
                    "'nonce-<random>'; object-src 'none'; base-uri 'none'; frame-ancestors "
                    "'none'`, and tighten it until your app works without 'unsafe-inline'."
                ),
                evidence="Content-Security-Policy header is missing"
                + (" (only Content-Security-Policy-Report-Only is set)" if report_only else ""),
                references=[CSP_REF],
            )
        ]
    problems = csp_problems(parse_csp(value))
    if not problems:
        return []
    return [
        url_finding(
            "FX-WEB-001",
            page.url,
            "csp:weak:" + "|".join(sorted(problems)),
            title="Weak Content-Security-Policy",
            description="The CSP is set, but it has gaps: " + "; ".join(problems) + ".",
            severity=Severity.MEDIUM,
            category=Category.HEADERS,
            cwe=[693],
            owasp=["A05:2021"],
            remediation=(
                "Use nonces or hashes instead of 'unsafe-inline', remove 'unsafe-eval' and wide "
                "sources, and add `object-src 'none'; base-uri 'none'`."
            ),
            evidence=f"Content-Security-Policy: {value[:500]}",
            confidence=Confidence.MEDIUM,
            references=[CSP_REF, "https://csp-evaluator.withgoogle.com/"],
        )
    ]


@register("hsts")
def check_hsts(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    if not page.url.lower().startswith("https://"):
        return []  # HSTS only applies to HTTPS responses; the HTTP→HTTPS redirect is FX-042
    value = page.headers.get("strict-transport-security", "")
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    max_age = int(match.group(1)) if match else 0
    if value and max_age >= HSTS_MIN_MAX_AGE:
        return []
    return [
        url_finding(
            "FX-WEB-002",
            page.url,
            "hsts:missing" if not value else f"hsts:short:{max_age}",
            title="No HSTS header" if not value else "HSTS max-age is too short",
            description=(
                "Strict-Transport-Security tells browsers to always use HTTPS for this site. "
                "Without it (or with a short max-age), a network attacker can downgrade the "
                "first visit to HTTP and intercept it."
            ),
            severity=Severity.MEDIUM,
            category=Category.TLS,
            cwe=[319],
            owasp=["A02:2021", "A05:2021"],
            remediation=(
                "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all "
                "HTTPS responses (add `preload` once every subdomain supports HTTPS)."
            ),
            evidence=f"Strict-Transport-Security: {value}" if value else "header missing",
            references=[HEADERS_REF],
        )
    ]


@register("clickjacking")
def check_clickjacking(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    if not page.is_html:
        return []
    xfo = page.headers.get("x-frame-options", "").strip().lower()
    csp = parse_csp(page.headers.get("content-security-policy", ""))
    if xfo in ("deny", "sameorigin") or "frame-ancestors" in csp:
        return []
    return [
        url_finding(
            "FX-WEB-003",
            page.url,
            "clickjacking",
            title="Page can be framed by other sites (clickjacking)",
            description=(
                "Neither X-Frame-Options nor CSP frame-ancestors is set, so another site can load "
                "this page in an invisible frame and trick users into clicking buttons on it."
            ),
            severity=Severity.MEDIUM,
            category=Category.HEADERS,
            cwe=[1021],
            owasp=["A05:2021"],
            remediation=(
                "Send `Content-Security-Policy: frame-ancestors 'none'` (or 'self'), plus "
                "`X-Frame-Options: DENY` for older browsers."
            ),
            evidence=f"X-Frame-Options: {xfo or '(missing)'}; no frame-ancestors",
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"
            ],
        )
    ]


@register("misc-headers")
def check_misc_headers(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    missing = []
    if page.headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if not page.headers.get("referrer-policy"):
        missing.append("Referrer-Policy")
    if page.is_html and not page.headers.get("permissions-policy"):
        missing.append("Permissions-Policy")
    if not missing:
        return []
    return [
        url_finding(
            "FX-WEB-004",
            page.url,
            "misc-headers:" + "|".join(missing),
            title="Missing security headers: " + ", ".join(h.split(":")[0] for h in missing),
            description=(
                "These headers are cheap defence in depth: nosniff stops browsers guessing "
                "content types, Referrer-Policy limits what URLs leak to other sites, and "
                "Permissions-Policy turns off browser features (camera, geolocation...) "
                "you don't use."
            ),
            severity=Severity.LOW,
            category=Category.HEADERS,
            cwe=[693],
            owasp=["A05:2021"],
            remediation=(
                "Add `X-Content-Type-Options: nosniff`, `Referrer-Policy: "
                "strict-origin-when-cross-origin` and a `Permissions-Policy` that disables "
                "unused features (helmet sets most of these for Express)."
            ),
            evidence="missing: " + ", ".join(missing),
            references=[HEADERS_REF],
        )
    ]


@register("version-disclosure")
def check_version_disclosure(ctx: WebContext) -> list[Finding]:
    page = ctx.home
    banners = []
    for name in BANNER_HEADERS:
        value = page.headers.get(name)
        if not value:
            continue
        if name == "server" and not _VERSION.search(value):
            continue  # `Server: nginx` without a version is harmless
        banners.append(f"{name.title()}: {value[:120]}")
    if not banners:
        return []
    return [
        url_finding(
            "FX-WEB-012",
            page.url,
            "banners:" + "|".join(b.split(":")[0] for b in banners),
            title="Server software and version are disclosed",
            description=(
                "Response headers reveal the software (and sometimes the exact version) behind "
                "the site. That helps attackers pick known exploits."
            ),
            severity=Severity.INFO,
            category=Category.INFO_DISCLOSURE,
            cwe=[200],
            owasp=["A05:2021"],
            remediation=(
                "Remove or genericise these headers: `app.disable('x-powered-by')` in Express "
                "(or helmet), `server_tokens off` in nginx, `ServerTokens Prod` in Apache."
            ),
            evidence="; ".join(banners),
            references=[HEADERS_REF],
        )
    ]
