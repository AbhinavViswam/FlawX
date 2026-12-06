"""Shared base for passive URL checks: a careful HTTP client and the check registry. Task: FX-040.

Passive checks send only ordinary GET/HEAD/OPTIONS requests, the kind any visitor's browser sends,
so they're allowed on any target (ADR-006 gates only active/intrusive tests). They're still
careful:
- Every request goes through a `RequestBudget`: local targets get `LOCAL_LIMITS`, public ones
  `PUBLIC_LIMITS` (5 req/s, 5000 max).
- Redirects are followed manually and **only within the same host** (http→https allowed), at
  most `MAX_REDIRECTS`.
- Response bodies are read up to `MAX_BODY_BYTES`. TLS is verified, except for loopback/private
  targets (local dev certificates); TLS problems are FX-042's job.
- `url.auth` headers/cookies from flawx.yml are sent, so authenticated pages can be checked.

Checks are functions `(WebContext) -> list[Finding]` registered in `WEB_CHECKS` by each task.
`run(target, config)` is the `web-passive` orchestrator unit.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from flawx import __version__
from flawx.config import Config
from flawx.core.fingerprint import compute_fingerprint
from flawx.core.safety import (
    LOCAL_LIMITS,
    PUBLIC_LIMITS,
    RequestBudget,
    RequestCapExceeded,
    ResolveFn,
    TargetClass,
    classify_host,
    system_resolve,
    target_host,
)
from flawx.models import (
    Category,
    Confidence,
    CoverageStatus,
    Finding,
    Location,
    LocationKind,
    Profile,
    Severity,
)
from flawx.runners.base import UnitResult

log = logging.getLogger(__name__)

UNIT_ID = "web-passive"
SOURCE = "web-passive"
USER_AGENT = f"FlawX/{__version__} (local security scan; https://github.com/flawx)"
TIMEOUT_S = 15.0
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Page:
    """A fetched response (after same-host redirects)."""

    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    redirects: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def is_html(self) -> bool:
        return "html" in self.headers.get("content-type", "").lower()


class WebClient:
    """A rate-limited, same-host HTTP client for passive checks."""

    def __init__(
        self,
        base_url: str,
        *,
        budget: RequestBudget,
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str] | None = None,
        verify: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url
        self.host = (urlsplit(base_url).hostname or "").lower()
        self.budget = budget
        self._verify = verify
        self._transport = transport
        self._anon: httpx.Client | None = None
        self._client = httpx.Client(
            headers={"User-Agent": USER_AGENT, **(headers or {})},
            cookies=dict(cookies or {}),
            timeout=TIMEOUT_S,
            follow_redirects=False,
            verify=verify,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()
        if self._anon is not None:
            self._anon.close()

    def _anonymous_client(self) -> httpx.Client:
        """A client without the configured auth headers/cookies, with an empty cookie jar."""
        if self._anon is None:
            self._anon = httpx.Client(
                headers={"User-Agent": USER_AGENT},
                timeout=TIMEOUT_S,
                follow_redirects=False,
                verify=self._verify,
                transport=self._transport,
            )
        self._anon.cookies.clear()
        return self._anon

    def __enter__(self) -> WebClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        anonymous: bool = False,
        content: bytes | None = None,
    ) -> Page:
        """Send one request and follow same-host redirects. Raises httpx.HTTPError.

        `anonymous=True` sends it without the configured `url.auth` headers/cookies and without
        cookies from earlier responses (used to test what a logged-out visitor gets).
        """
        client = self._anonymous_client() if anonymous else self._client
        current = url
        redirects: list[str] = []
        for _ in range(MAX_REDIRECTS + 1):
            self.budget.acquire()
            with client.stream(method, current, headers=headers, content=content) as response:
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) >= MAX_BODY_BYTES:
                        body = body[:MAX_BODY_BYTES]
                        break
                location = response.headers.get("location")
                if response.is_redirect and location and method in ("GET", "HEAD"):
                    target = urljoin(current, location)
                    if (urlsplit(target).hostname or "").lower() == self.host:
                        redirects.append(current)
                        current = target
                        continue
                return Page(current, response.status_code, response.headers, body, redirects)
        return Page(current, response.status_code, response.headers, body, redirects)

    def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, anonymous: bool = False
    ) -> Page:
        return self.request("GET", url, headers=headers, anonymous=anonymous)


@dataclass
class WebContext:
    target: str
    client: WebClient
    config: Config
    home: Page  # the target URL, fetched once and shared by all checks
    profile: Profile = Profile.STANDARD
    local: bool = False  # loopback/private target
    code_roots: tuple[Path, ...] = ()  # the scan's project folders (route map, FX-078)

    def url(self, path: str) -> str:
        return urljoin(self.home.url, path)

    def runs(self, catalogue_profile: str) -> bool:
        """Should a check whose CHECKS.md profile is Q/S/D run in this scan's profile?"""
        allowed = {Profile.QUICK: "Q", Profile.STANDARD: "QS", Profile.DEEP: "QSD"}
        return catalogue_profile in allowed[self.profile]


WebCheck = Callable[[WebContext], list[Finding]]
WEB_CHECKS: dict[str, WebCheck] = {}


def register(name: str) -> Callable[[WebCheck], WebCheck]:
    """Decorator: add a passive check to the `web-passive` unit."""

    def decorator(check: WebCheck) -> WebCheck:
        WEB_CHECKS[name] = check
        return check

    return decorator


def url_finding(
    rule_id: str,
    url: str,
    key: str,
    *,
    title: str,
    description: str,
    severity: Severity,
    category: Category,
    cwe: list[int],
    owasp: list[str],
    remediation: str,
    evidence: str | None = None,
    confidence: Confidence = Confidence.HIGH,
    references: list[str] | None = None,
    method: str = "GET",
    parameter: str | None = None,
) -> Finding:
    location = Location(kind=LocationKind.URL, url=url, method=method, parameter=parameter)
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, key),
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        category=category,
        cwe=cwe,
        owasp=owasp,
        location=location,
        evidence=evidence,
        remediation=remediation,
        references=references or [],
        sources=[SOURCE],
    )


def _load_checks() -> None:
    """Import the check modules so they register themselves (one line per module)."""
    from flawx.checks.web import (  # noqa: F401
        api_exposure,
        client_bundle,
        cookies,
        cors,
        dns_email,
        exposed_files,
        headers,
        routes,
        tls,
    )


def module_checks(module: str) -> dict[str, WebCheck]:
    """The registered checks defined in one module, e.g. for tests: `run(..., checks=...)`."""
    _load_checks()
    return {name: check for name, check in WEB_CHECKS.items() if check.__module__ == module}


def run(
    target: str,
    config: Config,
    *,
    profile: Profile = Profile.STANDARD,
    checks: Mapping[str, WebCheck] | None = None,
    resolve: ResolveFn = system_resolve,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    code_roots: Sequence[Path] = (),
) -> UnitResult:
    """The `web-passive` unit: fetch the target once, then run every registered check."""
    started = time.monotonic()
    if checks is None:
        _load_checks()
        checks = dict(WEB_CHECKS)
    url = target if "://" in target else f"http://{target}"
    if urlsplit(url).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    target_class = classify_host(target_host(url), resolve)
    if target_class is TargetClass.UNRESOLVED:
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"could not resolve the host of {target}"]
        )
    local = target_class in (TargetClass.LOOPBACK, TargetClass.PRIVATE)
    budget = RequestBudget(LOCAL_LIMITS if local else PUBLIC_LIMITS, sleep=sleep)
    findings: list[Finding] = []
    errors: list[str] = []
    ran: list[str] = []
    with WebClient(
        url,
        budget=budget,
        headers=config.url.auth.headers,
        cookies=config.url.auth.cookies,
        verify=not local,
        transport=transport,
    ) as client:
        try:
            home = client.get(url)
        except (httpx.HTTPError, RequestCapExceeded) as exc:
            return UnitResult(
                status=CoverageStatus.FAILED,
                errors=[f"could not fetch {url}: {exc}"],
                duration_s=time.monotonic() - started,
            )
        context = WebContext(
            target=url,
            client=client,
            config=config,
            home=home,
            profile=profile,
            local=local,
            code_roots=tuple(code_roots),
        )
        for name, check in checks.items():
            try:
                findings += check(context)
                ran.append(name)
            except RequestCapExceeded as exc:
                errors.append(f"{name}: {exc}")
                break
            except (httpx.HTTPError, ValueError, OSError) as exc:  # one check never stops the rest
                log.warning("web check %s failed: %s", name, exc)
                errors.append(f"{name}: {exc}")
    note = (
        f"{len(ran)} passive check(s) on {home.url} (HTTP {home.status}): "
        f"{len(findings)} findings, {budget.used} requests"
    )
    return UnitResult(
        findings=findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=errors,
        duration_s=time.monotonic() - started,
    )
