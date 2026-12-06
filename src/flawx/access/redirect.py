"""Open redirect parameter probing (FX-ACT-004). Task: FX-082.

Part of the gated `access-control` unit (ADR-006). Probes redirect-like query parameters on GET
endpoints with an unresolvable RFC 2606 destination (`https://flawx-redirect-probe.invalid/flawx`).

- Priority 1: GET endpoints from HAR, OpenAPI, or the code route map that already carry a
  redirect-like query parameter (`next`, `redirect`, `redirect_uri`, `returnTo`, `url`, ...).
- Priority 2: Auth/redirect routes from code (plus common fallbacks like `/login`, `/logout`, `/`)
  with common redirect parameter names. If the first probe on a path gets 404, the remaining
  parameter names on that path are skipped.
- Never follows external redirects (`WebClient.request` follows same-host redirects only). A 3xx
  response whose `Location` resolves to `flawx-redirect-probe.invalid` produces a medium finding
  (CWE-601). At most `MAX_PROBES` requests per scan.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from flawx.checks.code.routes import Route
from flawx.checks.web.base import Page, url_finding
from flawx.checks.web.routes import concrete_path
from flawx.config import Config
from flawx.models import Category, Confidence, Finding, Severity
from flawx.runners.zap_seed import collect_seeds

PROBE_HOST = "flawx-redirect-probe.invalid"
PROBE_VALUE = f"https://{PROBE_HOST}/flawx"
PROBE_SCHEME_RELATIVE = f"//{PROBE_HOST}/flawx"
MAX_PROBES = 12
REDIRECT_PARAMS = frozenset(
    {
        "next",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "returnurl",
        "returnto",
        "return_to",
        "url",
        "target",
        "dest",
        "destination",
        "continue",
        "goto",
        "callback",
        "to",
        "out",
        "r",
    }
)
FALLBACK_PARAMS = ("next", "redirect", "redirect_uri", "returnTo", "url")
REDIRECT_ROUTE = re.compile(
    r"(?i)/(?:login|signin|sign-in|logout|signout|auth|oauth|callback|redirect|sso|saml)\b"
)
FALLBACK_PATHS = ("/login", "/logout", "/auth/login", "/")
REF = "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"


def _with_param(path: str, param: str, value: str) -> str:
    parts = urlsplit(path)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    pairs.append((param, value))
    return urlunsplit(("", "", parts.path or "/", urlencode(pairs), ""))


def _is_external_redirect(page: Page | None, probe_url: str) -> str | None:
    if page is None or not 300 <= page.status < 400:
        return None
    raw_location = page.headers.get("location")
    if not raw_location:
        return None
    location = str(raw_location).strip()
    resolved = urljoin(probe_url, location)
    if (urlsplit(resolved).hostname or "").lower() == PROBE_HOST:
        return location
    return None


def _candidates(
    target: str,
    config: Config,
    routes: Sequence[Route],
    code_roots: Sequence[Path],
) -> list[tuple[str, list[str], bool]]:
    """Return `(base_path, param_names, known_param)` in probe priority order."""
    explicit: dict[str, list[str]] = {}
    seeds, _ = collect_seeds(target, config, code_roots, include_unsafe=False)
    for seed in seeds:
        if seed.method != "GET":
            continue
        parts = urlsplit(seed.path)
        clean_path = parts.path or "/"
        for key, _ in parse_qsl(parts.query, keep_blank_values=True):
            if key.lower() in REDIRECT_PARAMS:
                explicit.setdefault(clean_path, [])
                if key not in explicit[clean_path]:
                    explicit[clean_path].append(key)

    result: list[tuple[str, list[str], bool]] = [
        (path, params, True) for path, params in explicit.items()
    ]

    hinted_paths: list[str] = []
    for route in routes:
        if route.method not in ("GET", "ANY"):
            continue
        concrete = concrete_path(route.path)
        if concrete and REDIRECT_ROUTE.search(concrete):
            hinted_paths.append(concrete)
    for fallback in FALLBACK_PATHS:
        hinted_paths.append(fallback)

    for path in dict.fromkeys(hinted_paths):
        if path in explicit:
            continue
        result.append((path, list(FALLBACK_PARAMS), False))
    return result


def open_redirect_findings(
    fetch: Callable[[str], Page | None],
    absolute: Callable[[str], str],
    target: str,
    config: Config,
    routes: Sequence[Route],
    code_roots: Sequence[Path],
) -> tuple[list[Finding], str]:
    """Probe redirect parameters for unvalidated external redirects (FX-ACT-004)."""
    findings: list[Finding] = []
    used = 0
    seen_targets: set[tuple[str, str]] = set()

    for base_path, params, known_param in _candidates(target, config, routes, code_roots):
        if used >= MAX_PROBES:
            break
        for idx, param in enumerate(params):
            if used >= MAX_PROBES:
                break
            if (base_path, param) in seen_targets:
                continue
            seen_targets.add((base_path, param))
            values = (PROBE_VALUE, PROBE_SCHEME_RELATIVE) if known_param else (PROBE_VALUE,)
            found = False
            for v_idx, value in enumerate(values):
                if used >= MAX_PROBES:
                    break
                probe_path = _with_param(base_path, param, value)
                used += 1
                page = fetch(probe_path)
                if page is None or (
                    not known_param and idx == 0 and page.status == 404 and not page.redirects
                ):
                    if not known_param and idx == 0:
                        found = True  # abort remaining params on a 404 fallback path
                    break
                location = _is_external_redirect(page, absolute(probe_path))
                if location is None:
                    if v_idx == 0 and page.status == 404 and not page.redirects:
                        break
                    continue
                finding = url_finding(
                    "FX-ACT-004",
                    absolute(base_path),
                    f"redirect:{param}",
                    title=f"Open redirect via `{param}` parameter",
                    description=(
                        f"Passing an external URL in the `{param}` query parameter caused the "
                        f"server to redirect directly to that external host (`{PROBE_HOST}`). "
                        "Attackers can craft trusted links that bounce victims to phishing or "
                        "credential-harvesting sites."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.ACCESS_CONTROL,
                    cwe=[601],
                    owasp=["A01:2021"],
                    remediation=(
                        "Only allow relative paths (starting with a single `/`, never `//`) or "
                        "validate the destination host against a strict allowlist of trusted "
                        "domains."
                    ),
                    evidence=f"GET {probe_path} -> HTTP {page.status} Location: {location[:200]}",
                    parameter=param,
                    references=[REF],
                ).model_copy(update={"sources": ["access-control"]})
                findings.append(finding)
                found = True
                break
            if found:
                break  # one finding per vulnerable endpoint (or skip 404 fallback path)

    note = f"open redirect: {used} probe(s), {len(findings)} finding(s)"
    return findings, note
