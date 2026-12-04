"""Target guard for active / intrusive testing (ADR-006). Task: FX-005.

A *gated* unit (ZAP active, intrusive Nuclei, sqlmap, access-control tests) may only run when
:func:`check_target` allows it:

- loopback or private targets are always allowed. A hostname counts as private only if **every**
  address it resolves to is loopback, RFC 1918, IPv6 ULA (fc00::/7) or link-local;
- a public target is allowed only if its host is listed in `url.owned_domains` (exact match or a
  subdomain of a listed domain) **and** the user confirmed (`--i-own-this` or the interactive
  prompt, both handled by the CLI/orchestrator, which pass `confirmed=True`);
- a host that does not resolve is denied.

Every allowed decision carries request limits; gated units spend them via :class:`RequestBudget`.
Limits are constants here on purpose: changing them must not need a `flawx.yml` contract change.

Known limitation: the check happens once, before the scan. A hostile DNS server could answer
differently later (DNS rebinding); prefer IP or localhost targets for deep scans.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

ResolveFn = Callable[[str], list[str]]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)


class TargetClass(StrEnum):
    LOOPBACK = "loopback"
    PRIVATE = "private"
    PUBLIC = "public"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class RequestLimits:
    max_requests: int
    min_interval_s: float  # minimum seconds between two requests (1 / rate)


LOCAL_LIMITS = RequestLimits(max_requests=20_000, min_interval_s=0.02)  # 50 req/s
PUBLIC_LIMITS = RequestLimits(max_requests=5_000, min_interval_s=0.2)  # 5 req/s


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    target_class: TargetClass
    host: str
    reason: str
    limits: RequestLimits | None = None


def system_resolve(host: str) -> list[str]:
    """Resolve a hostname with the OS resolver. Returns [] if it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({str(info[4][0]) for info in infos})


def classify_ip(ip: IPAddress) -> TargetClass:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified:
        return TargetClass.LOOPBACK
    if any(ip in net for net in _PRIVATE_NETWORKS):
        return TargetClass.PRIVATE
    return TargetClass.PUBLIC


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])  # drop IPv6 zone id
    except ValueError:
        return None


def normalize_host(host: str) -> str:
    return host.strip().strip("[]").lower().rstrip(".")


def classify_host(host: str, resolve: ResolveFn = system_resolve) -> TargetClass:
    """Classify a hostname or IP literal. Only unresolvable hostnames are UNRESOLVED."""
    host = normalize_host(host)
    if not host:
        return TargetClass.UNRESOLVED
    if host == "localhost" or host.endswith(".localhost"):
        return TargetClass.LOOPBACK
    literal = _parse_ip(host)
    if literal is not None:
        return classify_ip(literal)

    classes = set()
    for address in resolve(host):
        ip = _parse_ip(address)
        classes.add(classify_ip(ip) if ip is not None else TargetClass.PUBLIC)
    if not classes:
        return TargetClass.UNRESOLVED
    if TargetClass.PUBLIC in classes:
        return TargetClass.PUBLIC
    if classes == {TargetClass.LOOPBACK}:
        return TargetClass.LOOPBACK
    return TargetClass.PRIVATE


def target_host(target: str) -> str:
    """Host part of a URL; bare `host[:port]` values are accepted too."""
    candidate = target.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        return normalize_host(urlsplit(candidate).hostname or "")
    except ValueError:
        return ""


def is_owned(host: str, owned_domains: Iterable[str]) -> bool:
    host = normalize_host(host)
    for domain in owned_domains:
        owned = normalize_host(domain)
        if owned and (host == owned or host.endswith("." + owned)):
            return True
    return False


def check_target(
    target: str,
    owned_domains: Iterable[str],
    confirmed: bool,
    resolve: ResolveFn = system_resolve,
) -> SafetyDecision:
    """Decide whether gated (active/intrusive) testing may run against `target`."""
    host = target_host(target)
    target_class = classify_host(host, resolve) if host else TargetClass.UNRESOLVED

    if target_class in (TargetClass.LOOPBACK, TargetClass.PRIVATE):
        return SafetyDecision(
            True, target_class, host, f"{host} is a {target_class.value} target", LOCAL_LIMITS
        )
    if target_class is TargetClass.UNRESOLVED:
        return SafetyDecision(
            False, target_class, host, f"could not resolve '{host or target}'; refusing to test"
        )
    if not is_owned(host, owned_domains):
        return SafetyDecision(
            False,
            target_class,
            host,
            f"{host} is public and not listed in url.owned_domains; active tests are blocked",
        )
    if not confirmed:
        return SafetyDecision(
            False,
            target_class,
            host,
            f"{host} is listed in url.owned_domains but not confirmed; pass --i-own-this",
        )
    return SafetyDecision(
        True, target_class, host, f"{host} is owned and confirmed by the user", PUBLIC_LIMITS
    )


class RequestCapExceeded(RuntimeError):
    """A gated unit tried to send more requests than its budget allows."""


class RequestBudget:
    """Thread-safe request cap + rate limit. `clock` and `sleep` are injectable for tests."""

    def __init__(
        self,
        limits: RequestLimits,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._limits = limits
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._used = 0
        self._last: float | None = None

    @property
    def used(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return self._limits.max_requests - self._used

    def acquire(self) -> None:
        """Wait until the next request may be sent; raise if the cap is reached."""
        with self._lock:
            if self._used >= self._limits.max_requests:
                raise RequestCapExceeded(
                    f"request cap of {self._limits.max_requests} reached; stopping"
                )
            if self._last is not None:
                wait = self._last + self._limits.min_interval_s - self._clock()
                if wait > 0:
                    self._sleep(wait)
            self._last = self._clock()
            self._used += 1
