"""JWT helpers for the access-control unit (FX-AC-004). Task: FX-063. Pure, no network.

Builds tampered variants of a token the user supplied (in `url.auth`) and checks HS256 tokens
offline against a small wordlist of weak secrets. Tokens are never logged or put in evidence.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

JWT_RE = re.compile(r"^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$")
_HMAC = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# Common placeholder/default secrets seen in tutorials, starters and leaked .env files.
WEAK_SECRETS = (
    "secret",
    "secretkey",
    "secret-key",
    "secret_key",
    "mysecret",
    "my-secret",
    "my_secret",
    "mysecretkey",
    "jwt",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret",
    "jwtSecret",
    "JWT_SECRET",
    "your-256-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "changeme",
    "change-me",
    "changethis",
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "test",
    "testing",
    "dev",
    "development",
    "default",
    "key",
    "private",
    "supersecret",
    "super-secret",
    "topsecret",
    "s3cr3t",
    "token",
    "auth",
    "shhhhh",
    "keyboard cat",
    "hello",
    "abc123",
    "",
)


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _encode_json(obj: Mapping[str, Any]) -> str:
    return b64url_encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


@dataclass(frozen=True)
class Jwt:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: str  # "<header>.<payload>" exactly as received
    signature: str

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))


def parse_jwt(token: str) -> Jwt | None:
    """Decode a compact JWS. Returns None if it isn't one (never raises)."""
    token = token.strip()
    if not JWT_RE.match(token):
        return None
    head, body, sig = token.split(".")
    try:
        header = json.loads(b64url_decode(head))
        payload = json.loads(b64url_decode(body))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return Jwt(header, payload, f"{head}.{body}", sig)


def find_token(headers: Mapping[str, str], cookies: Mapping[str, str]) -> tuple[str, str] | None:
    """The JWT in the auth config: ("header:<name>" | "cookie:<name>", token)."""
    for name, value in headers.items():
        candidate = re.sub(r"(?i)^bearer\s+", "", value.strip())
        if parse_jwt(candidate):
            return f"header:{name}", candidate
    for name, value in cookies.items():
        if parse_jwt(value):
            return f"cookie:{name}", value.strip()
    return None


def sign_hs(signing_input: str, secret: str, alg: str = "HS256") -> str:
    digest = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), _HMAC[alg]).digest()
    return b64url_encode(digest)


def make_token(
    header: Mapping[str, Any], payload: Mapping[str, Any], secret: str | None = None
) -> str:
    signing_input = f"{_encode_json(header)}.{_encode_json(payload)}"
    alg = str(header.get("alg", ""))
    sig = sign_hs(signing_input, secret, alg) if secret is not None and alg in _HMAC else ""
    return f"{signing_input}.{sig}"


def weak_secret(token: Jwt, wordlist: Iterable[str] = WEAK_SECRETS) -> str | None:
    """The wordlist secret that produces this HS* token's signature, if any (offline)."""
    if token.alg not in _HMAC:
        return None
    for secret in wordlist:
        expected = sign_hs(token.signing_input, secret, token.alg)
        if hmac.compare_digest(expected, token.signature):
            return secret
    return None


def tampered_variants(token: Jwt) -> dict[str, str]:
    """name -> forged token. None of them carries a valid signature."""
    variants: dict[str, str] = {}
    for alg in ("none", "None", "NONE"):
        header = {**token.header, "alg": alg}
        variants[f"alg:{alg}"] = make_token(header, token.payload)
    variants["signature stripped"] = f"{token.signing_input}."
    if token.signature:
        flipped = ("A" if token.signature[0] != "A" else "B") + token.signature[1:]
        variants["signature altered"] = f"{token.signing_input}.{flipped}"
    return variants


def expired_copy(token: Jwt, secret: str, now: float | None = None) -> str:
    """The same claims, expired an hour ago, correctly signed with the (weak) secret."""
    moment = int(now if now is not None else time.time())
    payload = {**token.payload, "iat": moment - 7200, "exp": moment - 3600}
    return make_token(token.header, payload, secret)
