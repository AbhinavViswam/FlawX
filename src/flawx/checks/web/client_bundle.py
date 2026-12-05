"""What the browser is served: secrets, internal URLs, outdated libraries, SRI, mixed content.
Task: FX-048.

All checks are profile S. They read the target page (`WebContext.home`); only the bundle check
fetches extra URLs: up to `MAX_SCRIPTS` same-host `<script src>` files (bodies are capped at 2 MB
by the base client). Third-party scripts are never fetched; their URL alone is analysed.

- FX-SEC-004 (critical): real credential formats in served JS, inline scripts or
  `__NEXT_DATA__`: AWS access key IDs (AKIA/ASIA), Stripe secret/restricted keys
  (`sk_`/`rk_` live/test), GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`), Slack tokens (`xox[abpr]-`) and PEM private keys. Anything the browser
  downloads is public, so these are leaked credentials.
- FX-WEB-019 (high): everything that leaks *information* rather than a working credential:
  internal URLs (loopback, RFC 1918 IPs, `*.internal`, `*.local`, `*.corp`, `*.localhost`) and
  Google `AIza` API keys (low confidence: browser keys are meant to be public, but they should
  be restricted by referrer/API). Not flagged: the target's own host, loopback URLs when the
  target itself is loopback (dev servers), and portless `http://localhost` (a common dummy base
  URL inside libraries).
  Publishable keys (`pk_live_`), JWTs (Supabase/Firebase anon keys) are deliberately ignored.
- FX-WEB-018 (medium): known-vulnerable or end-of-life versions of jQuery, AngularJS 1.x,
  Lodash, Bootstrap, Moment, Handlebars and Vue 2, detected from banner comments in fetched JS
  and from versioned script URLs (`jquery-1.12.4.min.js`, `/jquery/3.4.1/`, `lodash@4.17.15`).
  The "fixed in" table (`LIBRARIES`) is deliberately small and cites the CVE.
- FX-WEB-017 (low): `<script src>` / `<link rel=stylesheet>` on another host without an
  `integrity` attribute (one finding per third-party host).
- FX-WEB-020 (low): on HTTPS pages, `http://` URLs in script/link/img/iframe src/href or form
  action (one finding per page).

Evidence never contains a raw secret: secrets are shown via `redact.mask` and fingerprinted via
`redact.secret_digest`; internal URLs are reduced to scheme + host (no userinfo, path or query).
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import ClassVar
from urllib.parse import urljoin, urlsplit

import httpx

from flawx.checks.web.base import Page, WebContext, register, url_finding
from flawx.core.redact import mask, secret_digest
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

MAX_SCRIPTS = 15
MAX_LISTED = 10  # resources listed in one finding's evidence
SECRETS_REF = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
SRI_REF = "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
MIXED_REF = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
COMPONENTS_REF = "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"


# ---------------------------------------------------------------- HTML parsing


@dataclass
class PageResources:
    """Everything the checks need from one HTML page."""

    scripts: list[tuple[str, str | None]] = field(default_factory=list)  # (src, integrity)
    stylesheets: list[tuple[str, str | None]] = field(default_factory=list)  # (href, integrity)
    inline_scripts: list[str] = field(default_factory=list)
    next_data: str | None = None
    mixed_candidates: list[tuple[str, str]] = field(default_factory=list)  # (tag.attr, url)


class _ResourceParser(HTMLParser):
    _MIXED_ATTRS: ClassVar[dict[str, tuple[str, ...]]] = {
        "script": ("src",),
        "link": ("href",),
        "img": ("src",),
        "iframe": ("src",),
        "form": ("action",),
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.result = PageResources()
        self._in_script = False
        self._script_is_next_data = False
        self._script_buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): (value or "") for name, value in attrs}
        for attr in self._MIXED_ATTRS.get(tag, ()):
            if values.get(attr):
                self.result.mixed_candidates.append((f"{tag}.{attr}", values[attr].strip()))
        if tag == "script":
            src = values.get("src", "").strip()
            if src:
                self.result.scripts.append((src, values.get("integrity") or None))
            else:
                self._in_script = True
                self._script_is_next_data = values.get("id") == "__NEXT_DATA__"
                self._script_buffer = []
        elif tag == "link":
            rel = values.get("rel", "").lower().split()
            href = values.get("href", "").strip()
            if "stylesheet" in rel and href:
                self.result.stylesheets.append((href, values.get("integrity") or None))

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            content = "".join(self._script_buffer)
            if self._script_is_next_data:
                self.result.next_data = content
            elif content.strip():
                self.result.inline_scripts.append(content)
            self._in_script = False


def parse_resources(html: str) -> PageResources:
    parser = _ResourceParser()
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError) as exc:  # malformed markup: keep what we have
        log.warning("could not fully parse HTML: %s", exc)
    return parser.result


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _page_resources(ctx: WebContext) -> PageResources | None:
    if not ctx.home.is_html:
        return None
    return parse_resources(ctx.home.text)


# ---------------------------------------------------------------- secrets / internal URLs


@dataclass(frozen=True)
class SecretPattern:
    kind: str
    regex: re.Pattern[str]


CREDENTIAL_PATTERNS = (
    SecretPattern(
        "AWS access key ID", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
    ),
    SecretPattern(
        "Stripe secret key",
        re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"),
    ),
    SecretPattern(
        "GitHub token",
        re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})"),
    ),
    SecretPattern("Slack token", re.compile(r"(?<![A-Za-z0-9])xox[abpr]-[A-Za-z0-9-]{10,}")),
    SecretPattern(
        "private key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:[\s\S]{0,8000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)?"
        ),
    ),
)
GOOGLE_API_KEY = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")
_URL = re.compile(r"\bhttps?://[^\s\"'`<>()\\{}|^]+", re.I)
_INTERNAL_SUFFIXES = (".internal", ".local", ".corp", ".localhost")
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    )
)


def internal_host(url: str) -> str | None:
    """Return `scheme://host[:port]` when `url` points at an internal address, else None."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    internal = False
    if host == "localhost":
        internal = port is not None  # portless http://localhost is a common library dummy base
    elif host.endswith(_INTERNAL_SUFFIXES):
        internal = True
    else:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            ip = None
        if ip is not None:
            internal = any(ip in net for net in _INTERNAL_NETWORKS if ip.version == net.version)
    if not internal:
        return None
    return f"{parts.scheme.lower()}://{host}" + (f":{port}" if port is not None else "")


def _is_loopback_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@dataclass
class Source:
    label: str  # shown in evidence
    url: str  # finding location
    text: str


def find_credentials(text: str) -> list[tuple[str, str]]:
    """(kind, raw value) for every credential-format match, first occurrence only."""
    found: dict[str, tuple[str, str]] = {}
    for pattern in CREDENTIAL_PATTERNS:
        for match in pattern.regex.finditer(text):
            found.setdefault(match.group(0), (pattern.kind, match.group(0)))
    return list(found.values())


def _secret_findings(sources: list[Source]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for source in sources:
        for kind, value in find_credentials(source.text):
            digest = secret_digest(value)
            if digest in seen:
                continue
            seen.add(digest)
            findings.append(
                url_finding(
                    "FX-SEC-004",
                    source.url,
                    f"bundle-secret:{digest}",
                    title=f"{kind[0].upper()}{kind[1:]} exposed in client-side code",
                    description=(
                        f"A {kind} is in code the server sends to every browser ({source.label}). "
                        "Anyone can read it with the browser's dev tools, so treat it as leaked."
                    ),
                    severity=Severity.CRITICAL,
                    category=Category.SECRETS,
                    cwe=[798],
                    owasp=["A07:2021", "A05:2021"],
                    remediation=(
                        "Revoke and rotate the credential now. Keep secrets on the server only "
                        "(never in NEXT_PUBLIC_/VITE_/REACT_APP_ variables or getStaticProps "
                        "props) and call the third-party API from a server route instead."
                    ),
                    evidence=f"{kind} `{mask(value)}` in {source.label}",
                    references=[SECRETS_REF],
                )
            )
    return findings


def _leak_findings(sources: list[Source], ctx: WebContext) -> list[Finding]:
    findings: list[Finding] = []
    target_host = ctx.client.host
    target_loopback = _is_loopback_host(target_host)
    seen_keys: set[str] = set()
    for source in sources:
        hosts: list[str] = []
        for match in _URL.finditer(source.text):
            origin = internal_host(match.group(0))
            if origin is None:
                continue
            host = _host(origin)
            if host == target_host or (target_loopback and _is_loopback_host(host)):
                continue
            if origin not in hosts:
                hosts.append(origin)
        if hosts:
            key = f"internal-urls:{source.label}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    url_finding(
                        "FX-WEB-019",
                        source.url,
                        key,
                        title="Internal URLs exposed in client-side code",
                        description=(
                            f"Code sent to every browser ({source.label}) references internal "
                            "hosts. That maps your private network for attackers and often "
                            "means a development or staging config was shipped to production."
                        ),
                        severity=Severity.HIGH,
                        category=Category.INFO_DISCLOSURE,
                        cwe=[200],
                        owasp=["A05:2021"],
                        remediation=(
                            "Build production bundles with production config (check "
                            "NEXT_PUBLIC_*/VITE_* variables and page props) and keep internal "
                            "service URLs on the server."
                        ),
                        evidence=f"in {source.label}: " + ", ".join(sorted(hosts)[:MAX_LISTED]),
                        confidence=Confidence.MEDIUM,
                        references=[SECRETS_REF],
                    )
                )
        for match in GOOGLE_API_KEY.finditer(source.text):
            value = match.group(0)
            key = f"google-api-key:{secret_digest(value)}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            findings.append(
                url_finding(
                    "FX-WEB-019",
                    source.url,
                    key,
                    title="Google API key in client-side code",
                    description=(
                        f"A Google API key is in code sent to every browser ({source.label}). "
                        "Browser keys (Maps, Firebase) are meant to be public, but an "
                        "unrestricted key can be abused on your bill or for other Google APIs."
                    ),
                    severity=Severity.HIGH,
                    category=Category.SECRETS,
                    cwe=[200, 798],
                    owasp=["A05:2021"],
                    remediation=(
                        "In the Google Cloud console, restrict the key to your site's HTTP "
                        "referrers and to only the APIs it needs; rotate it if it was ever "
                        "unrestricted."
                    ),
                    evidence=f"Google API key `{mask(value)}` in {source.label}",
                    confidence=Confidence.LOW,
                    references=[
                        "https://cloud.google.com/docs/authentication/api-keys#securing",
                        SECRETS_REF,
                    ],
                )
            )
    return findings


# ---------------------------------------------------------------- outdated libraries


def parse_version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


@dataclass(frozen=True)
class VulnRange:
    introduced: str  # first affected version (inclusive)
    fixed: str | None  # first fixed version; None = end of life, no fix
    advisory: str  # short text, e.g. "XSS (CVE-2020-11022, CVE-2020-11023)"
    references: tuple[str, ...]


@dataclass(frozen=True)
class Library:
    name: str
    url_names: tuple[str, ...]  # names used in file/CDN paths
    banners: tuple[re.Pattern[str], ...]  # group(1) = version
    ranges: tuple[VulnRange, ...]


def _nvd(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve}"


_V = r"v?(\d+\.\d+\.\d+)"
LIBRARIES = (
    Library(
        "jQuery",
        ("jquery",),
        (re.compile(r"jQuery (?:JavaScript Library )?" + _V),),
        (
            VulnRange(
                "0.0.0",
                "3.5.0",
                "XSS in htmlPrefilter/DOM manipulation (CVE-2020-11022, CVE-2020-11023)",
                (_nvd("CVE-2020-11022"), _nvd("CVE-2020-11023")),
            ),
        ),
    ),
    Library(
        "AngularJS",
        ("angular", "angular.js"),
        (re.compile(r"AngularJS " + _V),),
        (
            VulnRange(
                "1.0.0",
                None,
                "AngularJS 1.x is end of life (no fixes since Jan 2022), with unfixed issues "
                "such as ReDoS CVE-2023-26116",
                (
                    "https://docs.angularjs.org/misc/version-support-status",
                    _nvd("CVE-2023-26116"),
                ),
            ),
        ),
    ),
    Library(
        "Lodash",
        ("lodash", "lodash.js"),
        (re.compile(r"\blodash " + _V, re.I),),
        (
            VulnRange(
                "0.0.0",
                "4.17.21",
                "command injection in template / prototype pollution "
                "(CVE-2021-23337, CVE-2020-8203)",
                (_nvd("CVE-2021-23337"), _nvd("CVE-2020-8203")),
            ),
        ),
    ),
    Library(
        "Bootstrap",
        ("bootstrap", "twitter-bootstrap"),
        (re.compile(r"Bootstrap " + _V),),
        (
            VulnRange(
                "0.0.0",
                "3.4.1",
                "XSS in tooltip/popover data-template (CVE-2019-8331)",
                (_nvd("CVE-2019-8331"),),
            ),
            VulnRange(
                "4.0.0",
                "4.3.1",
                "XSS in tooltip/popover data-template (CVE-2019-8331)",
                (_nvd("CVE-2019-8331"),),
            ),
        ),
    ),
    Library(
        "Moment",
        ("moment", "moment.js"),
        (re.compile(r"//! version : (\d+\.\d+\.\d+)[\s\S]{0,200}?momentjs\.com"),),
        (
            VulnRange(
                "0.0.0",
                "2.29.4",
                "ReDoS in RFC 2822 date parsing (CVE-2022-31129)",
                (_nvd("CVE-2022-31129"),),
            ),
        ),
    ),
    Library(
        "Handlebars",
        ("handlebars", "handlebars.js"),
        (re.compile(r"\bhandlebars " + _V, re.I),),
        (
            VulnRange(
                "0.0.0",
                "4.7.7",
                "remote code execution when compiling untrusted templates "
                "(CVE-2021-23369, CVE-2021-23383)",
                (_nvd("CVE-2021-23369"), _nvd("CVE-2021-23383")),
            ),
        ),
    ),
    Library(
        "Vue 2",
        ("vue",),
        (re.compile(r"Vue\.js " + _V),),
        (
            VulnRange(
                "2.0.0",
                None,
                "Vue 2 is end of life (no fixes since Dec 2023), with unfixed issues such as "
                "ReDoS CVE-2024-9506",
                ("https://v2.vuejs.org/eol/", _nvd("CVE-2024-9506")),
            ),
        ),
    ),
)
_LODASH_VERSION = re.compile(r"\bVERSION\s*=\s*['\"](\d+\.\d+\.\d+)['\"]")


def _url_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(n) for n in names)
    return re.compile(rf"(?:^|[/@])(?:{alternatives})[-.@/]{_V}(?=[-./]|$)")


_URL_PATTERNS = {lib.name: _url_pattern(lib.url_names) for lib in LIBRARIES}


def detect_libraries(script_url: str, body: str | None) -> list[tuple[Library, str]]:
    """(library, version) pairs detected from a script URL and (optionally) its content."""
    found: dict[str, tuple[Library, str]] = {}
    path = urlsplit(script_url).path.lower()
    for lib in LIBRARIES:
        match = _URL_PATTERNS[lib.name].search(path)
        if match:
            found[lib.name] = (lib, match.group(1))
            continue
        if body is None:
            continue
        head = body[:5000]  # banners sit at the top of the file
        for banner in lib.banners:
            banner_match = banner.search(head)
            if banner_match:
                found[lib.name] = (lib, banner_match.group(1))
                break
        if lib.name == "Lodash" and lib.name not in found and "lodash.com" in head:
            version = _LODASH_VERSION.search(body)
            if version:
                found[lib.name] = (lib, version.group(1))
    return list(found.values())


def vulnerable_range(lib: Library, version: str) -> VulnRange | None:
    current = parse_version(version)
    for vuln in lib.ranges:
        if current < parse_version(vuln.introduced):
            continue
        if vuln.fixed is None or current < parse_version(vuln.fixed):
            # EOL ranges apply only within the same major version they start in.
            if vuln.fixed is None and current[0] != parse_version(vuln.introduced)[0]:
                continue
            return vuln
    return None


def _library_findings(detected: list[tuple[str, Library, str]]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for script_url, lib, version in detected:
        key = f"client-lib:{lib.name}:{version}"
        if key in seen:
            continue
        seen.add(key)
        vuln = vulnerable_range(lib, version)
        if vuln is None:
            continue
        upgrade = (
            f"Upgrade {lib.name} to {vuln.fixed} or later"
            if vuln.fixed
            else f"Migrate off {lib.name} (or use a supported long-term-support fork)"
        )
        findings.append(
            url_finding(
                "FX-WEB-018",
                script_url,
                key,
                title=f"Vulnerable client-side library: {lib.name} {version}",
                description=(
                    f"The page loads {lib.name} {version}, which is affected by: {vuln.advisory}."
                ),
                severity=Severity.MEDIUM,
                category=Category.DEPENDENCY,
                cwe=[1104],
                owasp=["A06:2021"],
                remediation=f"{upgrade}, then re-test the pages that use it.",
                evidence=f"{lib.name} {version} detected in {script_url}",
                confidence=Confidence.MEDIUM,
                references=[*vuln.references, COMPONENTS_REF],
            )
        )
    return findings


# ---------------------------------------------------------------- the bundle check


def _fetch_script(ctx: WebContext, url: str) -> Page | None:
    try:
        page = ctx.client.get(url)
    except httpx.HTTPError as exc:
        log.warning("could not fetch script %s: %s", url, exc)
        return None
    if page.status != 200 or page.is_html:  # SPA fallbacks answer missing files with index.html
        return None
    return page


@register("client-bundle")
def check_client_bundle(ctx: WebContext) -> list[Finding]:
    """FX-SEC-004, FX-WEB-019 and FX-WEB-018 over the page's scripts."""
    if not ctx.runs("S"):
        return []
    resources = _page_resources(ctx)
    if resources is None:
        return []
    page_url = ctx.home.url
    sources: list[Source] = []
    if resources.next_data:
        sources.append(Source(f"__NEXT_DATA__ of {page_url}", page_url, resources.next_data))
    if resources.inline_scripts:
        inline = "\n".join(resources.inline_scripts)
        sources.append(Source(f"inline scripts of {page_url}", page_url, inline))

    detected: list[tuple[str, Library, str]] = []
    fetched: set[str] = set()
    for src, _integrity in resources.scripts:
        url = urljoin(page_url, src)
        if urlsplit(url).scheme not in ("http", "https"):
            continue
        same_host = _host(url) == ctx.client.host
        body: str | None = None
        if same_host and url not in fetched and len(fetched) < MAX_SCRIPTS:
            fetched.add(url)
            script = _fetch_script(ctx, url)
            if script is not None:
                body = script.text
                sources.append(Source(script.url, script.url, body))
        for lib, version in detect_libraries(url, body):
            detected.append((url, lib, version))

    return _secret_findings(sources) + _leak_findings(sources, ctx) + _library_findings(detected)


# ---------------------------------------------------------------- SRI + mixed content


@register("sri")
def check_sri(ctx: WebContext) -> list[Finding]:
    """FX-WEB-017: third-party scripts/stylesheets without an integrity attribute."""
    if not ctx.runs("S"):
        return []
    resources = _page_resources(ctx)
    if resources is None:
        return []
    page_url = ctx.home.url
    by_host: dict[str, list[str]] = {}
    for kind, refs in (("script", resources.scripts), ("stylesheet", resources.stylesheets)):
        for ref, integrity in refs:
            url = urljoin(page_url, ref)
            host = _host(url)
            if urlsplit(url).scheme not in ("http", "https") or not host:
                continue
            if host == ctx.client.host or integrity:
                continue
            listed = by_host.setdefault(host, [])
            if f"{kind} {url}" not in listed:
                listed.append(f"{kind} {url}")
    findings = []
    for host, items in sorted(by_host.items()):
        findings.append(
            url_finding(
                "FX-WEB-017",
                page_url,
                f"sri:{host}",
                title=f"Third-party resources from {host} have no Subresource Integrity",
                description=(
                    f"The page loads code from {host} without an `integrity` hash. If that "
                    "host or CDN is compromised, the attacker's script runs on your site with "
                    "full access to your users' sessions."
                ),
                severity=Severity.LOW,
                category=Category.SUPPLY_CHAIN,
                cwe=[353],
                owasp=["A08:2021"],
                remediation=(
                    'Add `integrity="sha384-..."` and `crossorigin="anonymous"` to pinned '
                    "third-party <script>/<link> tags, or self-host the files."
                ),
                evidence="; ".join(items[:MAX_LISTED])
                + (f" (+{len(items) - MAX_LISTED} more)" if len(items) > MAX_LISTED else ""),
                references=[SRI_REF],
            )
        )
    return findings


@register("mixed-content")
def check_mixed_content(ctx: WebContext) -> list[Finding]:
    """FX-WEB-020: http:// resources on an https page."""
    if not ctx.runs("S") or not ctx.home.url.lower().startswith("https://"):
        return []
    resources = _page_resources(ctx)
    if resources is None:
        return []
    items: list[str] = []
    for where, ref in resources.mixed_candidates:
        url = urljoin(ctx.home.url, ref)
        if url.lower().startswith("http://"):
            entry = f"{where}={url[:200]}"
            if entry not in items:
                items.append(entry)
    if not items:
        return []
    return [
        url_finding(
            "FX-WEB-020",
            ctx.home.url,
            "mixed-content",
            title="HTTPS page loads resources over plain HTTP",
            description=(
                "Resources fetched over http:// on an https:// page can be read or replaced by "
                "anyone on the network. Browsers block mixed scripts/frames (breaking the page) "
                "and a form posting to http:// sends its data unencrypted."
            ),
            severity=Severity.LOW,
            category=Category.TLS,
            cwe=[319],
            owasp=["A02:2021"],
            remediation=(
                "Load every resource (and submit every form) over https://, or use relative "
                "URLs; `Content-Security-Policy: upgrade-insecure-requests` is a safety net."
            ),
            evidence="; ".join(items[:MAX_LISTED])
            + (f" (+{len(items) - MAX_LISTED} more)" if len(items) > MAX_LISTED else ""),
            references=[MIXED_REF],
        )
    ]
