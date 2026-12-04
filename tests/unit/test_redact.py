"""Secret redaction (FX-010)."""

from __future__ import annotations

from flawx.core.redact import mask, redact, redact_private_keys, secret_digest

PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAflawxdemo\nZmFrZQ==\n"
    "-----END RSA PRIVATE KEY-----"
)


def test_redact_mask_keeps_short_prefix_only() -> None:
    assert mask("AKIAFLAWXDEMOK3Y7Q2Z") == "AKIA****"
    assert mask("short") == "****"
    assert mask("  padded-secret-value  ") == "padd****"
    assert mask(PEM) == "****"


def test_redact_replaces_every_occurrence_and_longest_first() -> None:
    text = 'key = "AKIAFLAWXDEMOK3Y7Q2Z"; again AKIAFLAWXDEMOK3Y7Q2Z; part AKIAFLAWX'
    out = redact(text, ["AKIAFLAWX", "AKIAFLAWXDEMOK3Y7Q2Z"])
    assert out == 'key = "AKIA****"; again AKIA****; part ****'


def test_redact_private_key_blocks() -> None:
    out = redact_private_keys(f"before\n{PEM}\nafter")
    assert out == (
        "before\n-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]\n-----END RSA PRIVATE KEY-----\nafter"
    )
    truncated = redact_private_keys("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk")
    assert truncated == "-----BEGIN OPENSSH PRIVATE KEY-----\n[REDACTED]"
    assert (
        redact_private_keys("-----BEGIN PUBLIC KEY-----\nabc") == "-----BEGIN PUBLIC KEY-----\nabc"
    )


def test_redact_handles_none_empty_and_blank_secrets() -> None:
    assert redact(None, ["x"]) is None
    assert redact("nothing here", ["", "   "]) == "nothing here"
    assert redact(PEM, [PEM]) == (
        "-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]\n-----END RSA PRIVATE KEY-----"
    )


def test_redact_secret_digest_is_stable_and_not_the_secret() -> None:
    digest = secret_digest("AKIAFLAWXDEMOK3Y7Q2Z")
    assert digest == secret_digest(" AKIAFLAWXDEMOK3Y7Q2Z\n")
    assert len(digest) == 64 and "AKIA" not in digest
    assert digest != secret_digest("AKIAFLAWXDEMOOTHER00")
