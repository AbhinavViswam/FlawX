"""JWT helpers (FX-063). Offline; tokens are built in the test with fake secrets."""

from __future__ import annotations

import pytest

from flawx.access.jwt import (
    expired_copy,
    find_token,
    make_token,
    parse_jwt,
    tampered_variants,
    weak_secret,
)

HEADER = {"alg": "HS256", "typ": "JWT"}
CLAIMS = {"id": 1, "name": "alice", "exp": 4102444800}
STRONG = "flawx-test-0f9c2d7e5b8a41c6a3e1d9b7f2c4e6a8"


def test_access_jwt_parse_and_roundtrip() -> None:
    token = make_token(HEADER, CLAIMS, STRONG)
    parsed = parse_jwt(token)
    assert parsed is not None and parsed.alg == "HS256" and parsed.payload == CLAIMS
    assert weak_secret(parsed) is None


@pytest.mark.parametrize("bad", ["", "abc", "a.b.c", "not.a.jwt!", "eyJhbGciOi.eyJ.@@"])
def test_access_jwt_parse_rejects_garbage(bad: str) -> None:
    assert parse_jwt(bad) is None


@pytest.mark.parametrize("secret", ["secret", "your-256-bit-secret", "keyboard cat", ""])
def test_access_jwt_weak_secret_found(secret: str) -> None:
    parsed = parse_jwt(make_token(HEADER, CLAIMS, secret))
    assert parsed is not None and weak_secret(parsed) == secret


def test_access_jwt_weak_secret_only_for_hmac() -> None:
    parsed = parse_jwt(make_token({"alg": "RS256"}, CLAIMS) + "c2ln")
    assert parsed is not None and weak_secret(parsed) is None


def test_access_jwt_tampered_variants_are_unsigned_or_wrong() -> None:
    parsed = parse_jwt(make_token(HEADER, CLAIMS, STRONG))
    assert parsed is not None
    variants = tampered_variants(parsed)
    assert set(variants) == {
        "alg:none",
        "alg:None",
        "alg:NONE",
        "signature stripped",
        "signature altered",
    }
    none = parse_jwt(variants["alg:none"])
    assert none is not None and none.alg == "none" and none.signature == ""
    assert none.payload == CLAIMS
    assert variants["signature stripped"].endswith(".")
    altered = parse_jwt(variants["signature altered"])
    assert altered is not None and altered.signature != parsed.signature


def test_access_jwt_expired_copy_is_signed_and_expired() -> None:
    parsed = parse_jwt(make_token(HEADER, CLAIMS, "secret"))
    assert parsed is not None
    expired = parse_jwt(expired_copy(parsed, "secret", now=1_000_000))
    assert expired is not None and expired.payload["exp"] == 1_000_000 - 3600
    assert weak_secret(expired) == "secret"  # validly signed


def test_access_jwt_find_token_in_header_or_cookie() -> None:
    token = make_token(HEADER, CLAIMS, STRONG)
    assert find_token({"Authorization": f"Bearer {token}"}, {}) == ("header:Authorization", token)
    assert find_token({"X-Api-Key": "abc"}, {"session": token}) == ("cookie:session", token)
    assert find_token({"X-Api-Key": "abc"}, {"sid": "opaque"}) is None
