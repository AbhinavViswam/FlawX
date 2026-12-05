"""Exposed files, source maps, directory listings, verbose errors, risky methods. Task: FX-044.

Every check here sends a few ordinary GET/OPTIONS requests (never PUT/DELETE/TRACE) and is
skipped when the home page itself is broken (HTTP 5xx), so a dead site doesn't eat the budget.

- FX-WEB-009 (high, Q): GETs a short list of sensitive paths (`/.git/HEAD`, `/.env`,
  `/package.json`, SQL dumps...). A hit needs HTTP 200/206 without a redirect AND content that
  really looks like that file type (`ref: refs/...` for .git/HEAD, KEY=VALUE lines for .env,
  parseable JSON with the expected keys, magic bytes for .DS_Store and zip...). HTML bodies never
  count, and a body identical to the reply for a random non-existent path (the soft-404 baseline,
  one extra request) is ignored, so SPAs/catch-all routes don't produce false positives. Evidence
  shows names and counts only: .env variable NAMES, never values.
- FX-WEB-010 (medium, Q): for up to `MAX_SCRIPTS` same-host `<script src>` files on the home page,
  tries `<script>.map`; if that isn't a source map it fetches the script once and follows its
  `sourceMappingURL` comment or `SourceMap` header. Reports a valid v3 map (`version: 3` plus
  `mappings`/`sources`/`sections`).
- FX-WEB-011 (medium, S): GETs a few common folders and looks for auto-generated listings
  ("Index of /", "Directory listing for", Express serve-index). The home page is checked too.
- FX-WEB-013 (medium, S): GETs a non-existent path and a malformed one (`/%`) and looks for stack
  traces / framework debug pages (Node, Python, Django, Werkzeug, Java, PHP, Laravel, Symfony,
  Rails, ASP.NET). The home page is checked too when it is an error.
- FX-WEB-014 (low, S): ONE `OPTIONS` request to the home URL. TRACE/TRACK in `Allow` or
  `Access-Control-Allow-Methods`, or PUT/DELETE in `Allow`, are reported. PUT/DELETE in the CORS
  header alone are not: the `cors` npm package advertises them by default and that only says what
  cross-origin scripts may try. We deliberately don't send TRACE (or PUT/DELETE) to confirm; an
  advertised method is reported with medium confidence.

Requests per scan (worst case): 009 = 1 baseline + 18 paths; 010 = up to 3 per script x 8;
011 = 6; 013 = 2; 014 = 1.
"""

from __future__ import annotations

import html
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from flawx.checks.web.base import Page, WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

# Fixed (not random) so a finding at one of these URLs keeps the same fingerprint across scans.
NOT_FOUND_PATH = "/flawx-not-found-7f3a9c2e.txt"
MALFORMED_PATH = "/%"
MAX_SCRIPTS = 8
PREVIEW_ITEMS = 8
SNIPPET_CHARS = 200
OWASP_MISCONFIG = ["A05:2021"]
WSTG_CONFIG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_"
    "Testing/02-Configuration_and_Deployment_Management_Testing/"
)


# ---------------------------------------------------------------- helpers


def _fetch(ctx: WebContext, url: str, headers: dict[str, str] | None = None) -> Page | None:
    """GET one URL; network errors skip just this probe (the budget error still propagates)."""
    try:
        return ctx.client.get(url, headers=headers)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        log.debug("probe %s failed: %s", url, exc)
        return None


def _home_broken(ctx: WebContext) -> bool:
    return ctx.home.status >= 500


def _looks_like_html(body: bytes) -> bool:
    head = body[:512].lstrip().lower()
    return head.startswith((b"<!doctype", b"<html", b"<head", b"<body", b"<?xml", b"<!--")) or (
        b"<html" in head
    )


def _json_object(body: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(body.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:PREVIEW_ITEMS])
    return shown + (f" (+{len(items) - PREVIEW_ITEMS} more)" if len(items) > PREVIEW_ITEMS else "")


def _lines(body: bytes) -> list[str]:
    text = body.decode("utf-8", errors="replace")
    return [line.strip() for line in text.splitlines() if line.strip()]


# ---------------------------------------------------------------- FX-WEB-009 validators
# Each validator returns a short, secret-free preview when the body really is that file, else None.

_GIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=")
_NPMRC_LINE = re.compile(r"^([@A-Za-z0-9_:/.\-]+)\s*=")
_HTPASSWD_LINE = re.compile(r"^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$|[./0-9A-Za-z]{13}$)")
_SQL = re.compile(
    r"CREATE\s+TABLE|INSERT\s+INTO|--\s*MySQL dump|PostgreSQL database dump",
    re.I,
)
_SECRET_KEY = re.compile(
    r"pass|secret|token|api[_-]?key|private|credential|auth|dsn|database", re.I
)


def _assignment_lines(body: bytes, pattern: re.Pattern[str]) -> list[str] | None:
    """Names of `NAME=...` lines when most non-comment lines are assignments, else None."""
    if _looks_like_html(body):
        return None
    lines = [line for line in _lines(body) if not line.startswith(("#", ";"))]
    names = [m.group(1) for line in lines if (m := pattern.match(line))]
    if not names or len(names) * 2 < len(lines):
        return None
    return names


def _check_git_head(body: bytes) -> str | None:
    text = body.decode("utf-8", errors="replace").strip()
    if text.startswith("ref: refs/") or _GIT_SHA.match(text):
        return text.splitlines()[0][:80]  # a branch name or commit id, not a secret
    return None


def _check_git_config(body: bytes) -> str | None:
    text = body.decode("utf-8", errors="replace")
    if _looks_like_html(body) or "[core]" not in text:
        return None
    sections = re.findall(r"^\s*\[([^\]\n]+)\]", text, re.M)
    # Remote URLs can embed credentials, so only section names are shown.
    return "sections: " + _names(sections)


def _check_env(body: bytes) -> str | None:
    names = _assignment_lines(body, _ENV_LINE)
    return f"{len(names)} variable(s), values hidden: {_names(names)}" if names else None


def _check_npmrc(body: bytes) -> str | None:
    names = _assignment_lines(body, _NPMRC_LINE)
    if not names:
        return None
    token = any("_auth" in n or "token" in n.lower() for n in names)
    return f"keys (values hidden): {_names(names)}" + (" (contains an auth token)" if token else "")


def _check_htpasswd(body: bytes) -> str | None:
    if _looks_like_html(body):
        return None
    lines = _lines(body)
    users = [line for line in lines if _HTPASSWD_LINE.match(line)]
    if not users or len(users) * 2 < len(lines):
        return None
    return f"{len(users)} user/password-hash line(s) (hidden)"


def _check_ds_store(body: bytes) -> str | None:
    return ".DS_Store file (lists the folder's file names)" if body[:8] == b"\0\0\0\1Bud1" else None


def _check_zip(body: bytes) -> str | None:
    return "ZIP archive (PK header)" if body[:4] == b"PK\x03\x04" else None


def _check_sql(body: bytes) -> str | None:
    if _looks_like_html(body) or body[:4] == b"PK\x03\x04":
        return None
    text = body.decode("utf-8", errors="replace")
    creates = len(re.findall(r"CREATE\s+TABLE", text, re.I))
    inserts = len(re.findall(r"INSERT\s+INTO", text, re.I))
    if not _SQL.search(text):
        return None
    return f"SQL dump: {creates} CREATE TABLE, {inserts} INSERT INTO statement(s) (content hidden)"


def _check_package_json(body: bytes) -> str | None:
    data = _json_object(body)
    if data is None or not ({"dependencies", "devDependencies", "scripts"} & data.keys()):
        return None
    deps = len(data.get("dependencies") or {}) + len(data.get("devDependencies") or {})
    name = str(data.get("name", "?"))[:80]
    return (
        f'package "{name}", {deps} dependencies, scripts: {_names(list(data.get("scripts") or {}))}'
    )


def _check_package_lock(body: bytes) -> str | None:
    data = _json_object(body)
    if data is None or "lockfileVersion" not in data:
        return None
    packages = data.get("packages") or data.get("dependencies") or {}
    return f"npm lockfile v{data['lockfileVersion']}, {len(packages)} entries"


def _check_composer_json(body: bytes) -> str | None:
    data = _json_object(body)
    if data is None or not ({"require", "require-dev", "autoload"} & data.keys()):
        return None
    return f"composer.json, {len(data.get('require') or {})} required packages"


def _check_vscode_settings(body: bytes) -> str | None:
    text = body.decode("utf-8", errors="replace").strip()
    if _looks_like_html(body) or not (text.startswith("{") and text.endswith("}")):
        return None
    keys = re.findall(r'"([A-Za-z0-9_.\-]+)"\s*:', text)  # JSONC: comments allowed, so no json
    return f"editor settings, keys: {_names(keys)}" if keys else None


def _check_config_json(body: bytes) -> str | None:
    data = _json_object(body)
    if data is None:
        return None
    sensitive = [key for key in _flat_keys(data) if _SECRET_KEY.search(key)]
    # A public SPA config.json is normal; only report one holding secret-looking keys.
    return f"keys that look sensitive (values hidden): {_names(sensitive)}" if sensitive else None


def _flat_keys(data: dict[str, Any], prefix: str = "", depth: int = 0) -> list[str]:
    keys: list[str] = []
    for key, value in data.items():
        full = f"{prefix}{key}"
        keys.append(full)
        if isinstance(value, dict) and depth < 3:
            keys += _flat_keys(value, f"{full}.", depth + 1)
    return keys


def _check_server_status(body: bytes) -> str | None:
    text = body.decode("utf-8", errors="replace")
    return "Apache mod_status page" if "Apache Server Status" in text else None


@dataclass(frozen=True)
class ExposedPath:
    path: str
    label: str
    validate: Callable[[bytes], str | None]
    binary: bool = False  # only the first bytes are needed: send a Range header


EXPOSED_PATHS: tuple[ExposedPath, ...] = (
    ExposedPath("/.git/HEAD", "Git repository metadata", _check_git_head),
    ExposedPath("/.git/config", "Git repository config", _check_git_config),
    ExposedPath("/.env", "environment file", _check_env),
    ExposedPath("/.env.local", "environment file", _check_env),
    ExposedPath("/.env.production", "environment file", _check_env),
    ExposedPath("/.DS_Store", "macOS folder index", _check_ds_store, binary=True),
    ExposedPath("/package.json", "npm package manifest", _check_package_json),
    ExposedPath("/package-lock.json", "npm lockfile", _check_package_lock),
    ExposedPath("/composer.json", "PHP Composer manifest", _check_composer_json),
    ExposedPath("/.npmrc", "npm config", _check_npmrc),
    ExposedPath("/.htpasswd", "Apache password file", _check_htpasswd),
    ExposedPath("/server-status", "Apache server-status page", _check_server_status),
    ExposedPath("/backup.zip", "backup archive", _check_zip, binary=True),
    ExposedPath("/backup.sql", "database dump", _check_sql, binary=True),
    ExposedPath("/db.sql", "database dump", _check_sql, binary=True),
    ExposedPath("/dump.sql", "database dump", _check_sql, binary=True),
    ExposedPath("/.vscode/settings.json", "editor settings", _check_vscode_settings),
    ExposedPath("/config.json", "configuration file", _check_config_json),
)
_RANGE = {"Range": "bytes=0-65535"}


def _soft_404_body(ctx: WebContext) -> bytes | None:
    """Body the server returns with 200 for a path that can't exist (SPA catch-all), else None."""
    page = _fetch(ctx, ctx.url(NOT_FOUND_PATH))
    if page is None or page.status not in (200, 206) or not page.body:
        return None
    return page.body


@register("exposed-files")
def check_exposed_files(ctx: WebContext) -> list[Finding]:
    if _home_broken(ctx):
        return []
    soft_404 = _soft_404_body(ctx)
    findings: list[Finding] = []
    for item in EXPOSED_PATHS:
        page = _fetch(ctx, ctx.url(item.path), _RANGE if item.binary else None)
        if page is None or page.status not in (200, 206) or page.redirects or not page.body:
            continue
        if soft_404 is not None and (page.body == soft_404 or page.body == ctx.home.body):
            continue
        preview = item.validate(page.body)
        if preview is None:
            continue
        size = page.headers.get("content-length") or str(len(page.body))
        findings.append(
            url_finding(
                "FX-WEB-009",
                page.url,
                f"exposed:{item.path}",
                title=f"Exposed {item.label}: {item.path}",
                description=(
                    f"Anyone can download {item.path} from this site. Files like this reveal "
                    "source code, configuration, credentials or database contents that should "
                    "never be served publicly."
                ),
                severity=Severity.HIGH,
                category=Category.INFO_DISCLOSURE,
                cwe=[538, 552],
                owasp=OWASP_MISCONFIG,
                remediation=(
                    "Remove the file from the web root (or block it in the server config, e.g. "
                    "deny dot-files and backups). Serve only a dedicated build/public folder, "
                    "never the project root. If it held secrets, rotate them."
                ),
                evidence=f"GET {item.path} -> HTTP {page.status}, {size} bytes; {preview}",
                references=[
                    WSTG_CONFIG + "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_"
                    "Information",
                    "https://cwe.mitre.org/data/definitions/538.html",
                ],
            )
        )
    return findings


# ---------------------------------------------------------------- FX-WEB-010

_SCRIPT_SRC = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)", re.I)
_MAP_COMMENT = re.compile(rb"[#@]\s*sourceMappingURL\s*=\s*(\S+)")


def script_urls(ctx: WebContext) -> list[str]:
    """Same-host `.js` script URLs on the home page (at most MAX_SCRIPTS, no duplicates)."""
    if not ctx.home.is_html:
        return []
    urls: list[str] = []
    for src in _SCRIPT_SRC.findall(ctx.home.text):
        url = urljoin(ctx.home.url, html.unescape(src)).split("#")[0]
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != (
            ctx.client.host
        ):
            continue
        if parts.path.endswith((".js", ".mjs")) and url not in urls:
            urls.append(url)
    return urls[:MAX_SCRIPTS]


def _source_map(page: Page | None) -> dict[str, Any] | None:
    if page is None or page.status != 200 or page.redirects:
        return None
    data = _json_object(page.body)
    if data is None or data.get("version") != 3:
        return None
    return data if {"mappings", "sources", "sections"} & data.keys() else None


def _declared_map_url(script: Page) -> str | None:
    header = str(script.headers.get("sourcemap") or script.headers.get("x-sourcemap") or "")
    if header.strip():
        return urljoin(script.url, header.strip())
    matches = _MAP_COMMENT.findall(script.body[-4096:])
    if not matches:
        return None
    ref = matches[-1].decode("utf-8", errors="replace")
    return None if ref.startswith("data:") else urljoin(script.url, ref)


@register("source-maps")
def check_source_maps(ctx: WebContext) -> list[Finding]:
    if _home_broken(ctx):
        return []
    findings: list[Finding] = []
    seen: set[str] = set()
    for script in script_urls(ctx):
        guess = urlsplit(script)._replace(query="").geturl() + ".map"
        map_url, data = guess, _source_map(_fetch(ctx, guess))
        if data is None:
            script_page = _fetch(ctx, script)
            declared = _declared_map_url(script_page) if script_page is not None else None
            if (
                declared
                and declared != guess
                and urlsplit(declared).hostname == urlsplit(script).hostname
            ):
                map_url, data = declared, _source_map(_fetch(ctx, declared))
        if data is None or map_url in seen:
            continue
        seen.add(map_url)
        sources = [str(s) for s in data.get("sources") or []]
        with_content = bool(data.get("sourcesContent"))
        findings.append(
            url_finding(
                "FX-WEB-010",
                map_url,
                f"source-map:{urlsplit(map_url).path}",
                title=f"JavaScript source map is public: {urlsplit(map_url).path}",
                description=(
                    "The source map lets anyone rebuild your original front-end source code, "
                    "including comments, internal file names and logic you didn't mean to ship."
                ),
                severity=Severity.MEDIUM,
                category=Category.INFO_DISCLOSURE,
                cwe=[540],
                owasp=OWASP_MISCONFIG,
                remediation=(
                    "Don't deploy `.map` files to production (e.g. `productionBrowserSourceMaps: "
                    "false` in Next.js, `build.sourcemap: false` in Vite, or upload them only to "
                    "your error tracker), or block `*.map` at the server."
                ),
                evidence=(
                    f"source map for {urlsplit(script).path}: {len(sources)} source file(s)"
                    + (" with full source code (sourcesContent)" if with_content else "")
                    + (f": {_names(sources)}" if sources else "")
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Glossary/Source_map",
                    "https://cwe.mitre.org/data/definitions/540.html",
                ],
            )
        )
    return findings


# ---------------------------------------------------------------- FX-WEB-011

LISTING_PATHS = ("/static/", "/assets/", "/uploads/", "/public/", "/files/", "/images/")
_LISTING = re.compile(
    r"<title>\s*(?:Index of /|Directory listing for /|listing directory /)"
    r"|<h1>\s*Index of /|Directory listing for /",
    re.I,
)


def _listing_finding(page: Page) -> Finding:
    path = urlsplit(page.url).path or "/"
    match = _LISTING.search(page.text)
    return url_finding(
        "FX-WEB-011",
        page.url,
        f"listing:{path}",
        title=f"Directory listing enabled: {path}",
        description=(
            "The server shows an automatic list of every file in this folder, so visitors can "
            "find files that were never linked, such as backups, uploads or old builds."
        ),
        severity=Severity.MEDIUM,
        category=Category.CONFIG,
        cwe=[548],
        owasp=OWASP_MISCONFIG,
        remediation=(
            "Turn directory listings off (`Options -Indexes` in Apache, `autoindex off` in nginx, "
            "don't use `serve-index` in Express) and serve an index page or a 404 instead."
        ),
        evidence=f"GET {path} -> HTTP {page.status}; page contains "
        f'"{match.group(0).strip() if match else "Index of"}"',
        references=[
            WSTG_CONFIG + "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/548.html",
        ],
    )


@register("directory-listing")
def check_directory_listing(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S") or _home_broken(ctx):
        return []
    findings: list[Finding] = []
    if ctx.home.status == 200 and _LISTING.search(ctx.home.text):
        findings.append(_listing_finding(ctx.home))
    for path in LISTING_PATHS:
        page = _fetch(ctx, ctx.url(path))
        if page is None or page.status != 200 or page.body == ctx.home.body:
            continue
        if _LISTING.search(page.text):
            findings.append(_listing_finding(page))
    return findings


# ---------------------------------------------------------------- FX-WEB-013

ERROR_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Node.js stack trace",
        re.compile(
            r"\n\s*at [^\n]{0,200}?\(?(?:/|[A-Za-z]:\\|node:|file:)"
            r"[^\n]*?\.[cm]?js:\d+:\d+\)?"
        ),
    ),
    ("Node.js stack trace", re.compile(r"at Object\.<anonymous>|at Layer\.handle")),
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    (
        "Django debug page",
        re.compile(r"seeing this error because you have\s*(?:<code>)?\s*DEBUG\s*=\s*True"),
    ),
    ("Werkzeug debugger", re.compile(r"Werkzeug Debugger|werkzeug\.debug")),
    ("Java stack trace", re.compile(r"\n\s*at [\w$.]+\([\w$]+\.java:\d+\)")),
    (
        "Spring Whitelabel error with exception",
        re.compile(r"Whitelabel Error Page[\s\S]{0,2000}?\b[\w.]+(?:Exception|Error)\b"),
    ),
    ("PHP error", re.compile(r"(?:Fatal error|Parse error|Warning)</b>:.{0,300} on line <b>\d+")),
    ("PHP stack trace", re.compile(r"Stack trace:\s*\n#0 ")),
    (
        "Laravel/Ignition debug page",
        re.compile(r"Whoops! There was an error|Illuminate\\|facade/ignition"),
    ),
    ("Symfony debug page", re.compile(r"Symfony\\Component\\|sf-toolbar|Symfony Exception")),
    ("Rails debug page", re.compile(r"Action Controller: Exception caught")),
    (
        "ASP.NET error page",
        re.compile(
            r"Server Error in '[^']*' Application|Microsoft \.NET Framework Version|"
            r"ASP\.NET Version:|\[\w+Exception: "
        ),
    ),
)


def _readable(page: Page) -> str:
    """Body with HTML escapes and <br> undone, so escaped stack traces still match."""
    text = re.sub(r"<br\s*/?>", "\n", page.text, flags=re.I)
    return html.unescape(text).replace("\xa0", " ")


def find_error_marker(page: Page) -> tuple[str, str] | None:
    """(marker name, short snippet) for the first debug/stack-trace marker in the page."""
    text = _readable(page)
    for name, pattern in ERROR_MARKERS:
        match = pattern.search(text)
        if match:
            start = max(match.start() - 40, 0)
            snippet = " ".join(text[start : start + SNIPPET_CHARS].split())
            return name, snippet
    return None


@register("verbose-errors")
def check_verbose_errors(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S"):
        return []
    # The home page counts only when it is itself an error (a docs page may quote a trace).
    pages: list[Page] = [ctx.home] if ctx.home.status >= 400 else []
    if not _home_broken(ctx):
        for path in (NOT_FOUND_PATH, MALFORMED_PATH):
            page = _fetch(ctx, ctx.url(path))
            if page is not None:
                pages.append(page)
    findings: list[Finding] = []
    seen: set[str] = set()
    for page in pages:
        hit = find_error_marker(page)
        if hit is None or hit[0] in seen:
            continue
        seen.add(hit[0])
        name, snippet = hit
        findings.append(
            url_finding(
                "FX-WEB-013",
                page.url,
                f"verbose-error:{name}",
                title=f"Verbose error page: {name}",
                description=(
                    "An error response shows internal details (stack trace, file paths, "
                    "framework debug page). That tells attackers how the app is built and where "
                    "to aim; some debug pages even allow running code."
                ),
                severity=Severity.MEDIUM,
                category=Category.INFO_DISCLOSURE,
                cwe=[209, 489],
                owasp=OWASP_MISCONFIG,
                remediation=(
                    "Run in production mode (`NODE_ENV=production` for Express, `DEBUG = False` "
                    "for Django, `APP_DEBUG=false` for Laravel) and use a generic error handler "
                    "that logs details server-side and returns a plain message."
                ),
                evidence=f"HTTP {page.status} at {urlsplit(page.url).path}: {name}: {snippet}",
                confidence=Confidence.HIGH,
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/209.html",
                ],
            )
        )
    return findings


# ---------------------------------------------------------------- FX-WEB-014

_ALWAYS_RISKY = ("TRACE", "TRACK")
_WRITE_METHODS = ("PUT", "DELETE")


def _methods(value: str) -> set[str]:
    return {m.strip().upper() for m in value.split(",") if m.strip()}


@register("http-methods")
def check_http_methods(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S") or _home_broken(ctx):
        return []
    try:
        page = ctx.client.request("OPTIONS", ctx.home.url)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        log.debug("OPTIONS %s failed: %s", ctx.home.url, exc)
        return []
    if page.status >= 400:
        return []
    allow = _methods(page.headers.get("allow", ""))
    cors = _methods(page.headers.get("access-control-allow-methods", ""))
    risky = [m for m in _ALWAYS_RISKY if m in allow or m in cors]
    risky += [m for m in _WRITE_METHODS if m in allow]
    if not risky:
        return []
    shown = []
    if allow:
        shown.append(f"Allow: {', '.join(sorted(allow))}")
    if cors and any(m in cors for m in _ALWAYS_RISKY):
        shown.append(f"Access-Control-Allow-Methods: {', '.join(sorted(cors))}")
    return [
        url_finding(
            "FX-WEB-014",
            page.url,
            "methods:" + "|".join(sorted(risky)),
            title="Risky HTTP methods advertised: " + ", ".join(risky),
            description=(
                "The server says it accepts these methods on the site root. TRACE/TRACK echo "
                "requests back (cross-site tracing), and PUT/DELETE on static paths can let "
                "anyone upload or delete files if they really work. FlawX only read the "
                "advertised list and didn't try them."
            ),
            severity=Severity.LOW,
            category=Category.CONFIG,
            cwe=[650, 749],
            owasp=OWASP_MISCONFIG,
            remediation=(
                "Allow only the methods each route needs (usually GET, HEAD, POST): disable "
                "TRACE (`TraceEnable off` in Apache; nginx rejects it by default) and remove "
                "WebDAV/PUT/DELETE handlers from static paths."
            ),
            evidence=f"OPTIONS {urlsplit(page.url).path or '/'} -> HTTP {page.status}; "
            + "; ".join(shown),
            confidence=Confidence.MEDIUM,
            method="OPTIONS",
            references=[
                WSTG_CONFIG + "06-Test_HTTP_Methods",
                "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
            ],
        )
    ]
