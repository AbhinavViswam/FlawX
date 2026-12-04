"""Safety guard tests (FX-005). DNS is always faked: no network."""

from __future__ import annotations

import pytest

from flawx.core.safety import (
    LOCAL_LIMITS,
    PUBLIC_LIMITS,
    RequestBudget,
    RequestCapExceeded,
    RequestLimits,
    TargetClass,
    check_target,
    classify_host,
    is_owned,
)

FAKE_DNS: dict[str, list[str]] = {
    "example.com": ["93.184.215.14"],
    "app.example.com": ["93.184.215.15"],
    "intranet.corp": ["10.1.2.3"],
    "rebind.example.net": ["192.168.1.20"],
    "mixed.example.net": ["10.0.0.5", "8.8.8.8"],
    "loop.test": ["127.0.0.1", "::1"],
}


def fake_resolve(host: str) -> list[str]:
    return FAKE_DNS.get(host, [])


def no_dns(host: str) -> list[str]:
    raise AssertionError(f"DNS must not be used for {host}")


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", TargetClass.LOOPBACK),
        ("127.5.6.7", TargetClass.LOOPBACK),
        ("::1", TargetClass.LOOPBACK),
        ("[::1]", TargetClass.LOOPBACK),
        ("0.0.0.0", TargetClass.LOOPBACK),  # noqa: S104 - a target, not a bind
        ("localhost", TargetClass.LOOPBACK),
        ("LOCALHOST.", TargetClass.LOOPBACK),
        ("api.localhost", TargetClass.LOOPBACK),
        ("10.0.0.1", TargetClass.PRIVATE),
        ("10.255.255.255", TargetClass.PRIVATE),
        ("172.16.0.1", TargetClass.PRIVATE),
        ("172.31.255.254", TargetClass.PRIVATE),
        ("192.168.1.1", TargetClass.PRIVATE),
        ("169.254.169.254", TargetClass.PRIVATE),
        ("fd00::1", TargetClass.PRIVATE),
        ("fe80::1%eth0", TargetClass.PRIVATE),
        ("::ffff:192.168.0.1", TargetClass.PRIVATE),
        ("172.32.0.1", TargetClass.PUBLIC),
        ("11.0.0.1", TargetClass.PUBLIC),
        ("8.8.8.8", TargetClass.PUBLIC),
        ("2606:4700::1111", TargetClass.PUBLIC),
    ],
)
def test_classify_host_literals_without_dns(host: str, expected: TargetClass) -> None:
    assert classify_host(host, resolve=no_dns) is expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", TargetClass.PUBLIC),
        ("intranet.corp", TargetClass.PRIVATE),
        ("rebind.example.net", TargetClass.PRIVATE),
        ("mixed.example.net", TargetClass.PUBLIC),
        ("loop.test", TargetClass.LOOPBACK),
        ("does-not-exist.invalid", TargetClass.UNRESOLVED),
        ("", TargetClass.UNRESOLVED),
    ],
)
def test_classify_host_resolved_names(host: str, expected: TargetClass) -> None:
    assert classify_host(host, resolve=fake_resolve) is expected


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:3000",
        "http://[::1]:8080/api",
        "http://10.0.0.8",
        "https://172.16.4.4",
        "http://192.168.0.10/login",
        "http://localhost:3000",
        "localhost:3000",
    ],
)
def test_check_target_allows_local_targets_without_confirmation(target: str) -> None:
    decision = check_target(target, owned_domains=[], confirmed=False, resolve=no_dns)
    assert decision.allowed
    assert decision.limits == LOCAL_LIMITS


def test_check_target_allows_domain_resolving_to_private_ip() -> None:
    decision = check_target(
        "http://rebind.example.net", owned_domains=[], confirmed=False, resolve=fake_resolve
    )
    assert decision.allowed
    assert decision.target_class is TargetClass.PRIVATE


def test_check_target_blocks_public_domain_not_owned() -> None:
    decision = check_target(
        "https://example.com", owned_domains=[], confirmed=True, resolve=fake_resolve
    )
    assert not decision.allowed
    assert "owned_domains" in decision.reason
    assert decision.limits is None


def test_check_target_blocks_owned_public_domain_without_confirmation() -> None:
    decision = check_target(
        "https://example.com", owned_domains=["example.com"], confirmed=False, resolve=fake_resolve
    )
    assert not decision.allowed
    assert "--i-own-this" in decision.reason


def test_check_target_allows_owned_public_domain_with_confirmation() -> None:
    decision = check_target(
        "https://app.example.com/x",
        owned_domains=["Example.com."],
        confirmed=True,
        resolve=fake_resolve,
    )
    assert decision.allowed
    assert decision.target_class is TargetClass.PUBLIC
    assert decision.limits == PUBLIC_LIMITS


def test_check_target_blocks_mixed_public_private_resolution() -> None:
    decision = check_target(
        "http://mixed.example.net", owned_domains=[], confirmed=True, resolve=fake_resolve
    )
    assert not decision.allowed


def test_check_target_blocks_unresolvable_host() -> None:
    decision = check_target(
        "http://nope.invalid", owned_domains=["nope.invalid"], confirmed=True, resolve=fake_resolve
    )
    assert not decision.allowed
    assert decision.target_class is TargetClass.UNRESOLVED


def test_is_owned_requires_label_boundary() -> None:
    assert is_owned("api.example.com", ["example.com"])
    assert is_owned("example.com", ["example.com"])
    assert not is_owned("evilexample.com", ["example.com"])
    assert not is_owned("example.com.evil.net", ["example.com"])
    assert not is_owned("example.com", [""])


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_request_budget_rate_limits() -> None:
    fake = FakeClock()
    budget = RequestBudget(RequestLimits(10, 0.5), clock=fake.clock, sleep=fake.sleep)
    budget.acquire()
    budget.acquire()
    fake.now += 0.2
    budget.acquire()
    assert fake.sleeps == [0.5, pytest.approx(0.3)]
    assert budget.used == 3
    assert budget.remaining == 7


def test_request_budget_cap_raises() -> None:
    fake = FakeClock()
    budget = RequestBudget(RequestLimits(2, 0.0), clock=fake.clock, sleep=fake.sleep)
    budget.acquire()
    budget.acquire()
    with pytest.raises(RequestCapExceeded):
        budget.acquire()
    assert fake.sleeps == []
