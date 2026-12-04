"""Redacts secrets in evidence before storing/reporting. Task: FX-010.

Rules:
- A secret is shown as its first 4 characters plus `****` (only `****` when it is shorter than
  12 characters), e.g. `AKIA****`. That is enough to recognise which key it is, but not to use it.
- PEM private-key blocks keep their BEGIN/END lines; the body becomes `[REDACTED]`.
- Fingerprints use `secret_digest(secret)` (sha256), never the secret itself, so a secret gets
  the same fingerprint wherever it moves without ever being stored.

Raw secrets must never reach a `Finding`, the database, reports or logs.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

MASK = "****"
SHOW_PREFIX = 4
MIN_LENGTH_FOR_PREFIX = 12

_PEM_BLOCK = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r".*?"
    r"(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)


def mask(secret: str) -> str:
    """`AKIAFLAWXDEMOK3Y7Q2Z` -> `AKIA****`; short secrets -> `****`."""
    secret = secret.strip()
    if len(secret) < MIN_LENGTH_FOR_PREFIX or secret.startswith("-----BEGIN"):
        return MASK
    return secret[:SHOW_PREFIX] + MASK


def redact_private_keys(text: str) -> str:
    """Replace the body of every PEM private-key block with `[REDACTED]`."""

    def keep_markers(match: re.Match[str]) -> str:
        end = match.group(2)
        return f"{match.group(1)}\n[REDACTED]" + (f"\n{end}" if end else "")

    return _PEM_BLOCK.sub(keep_markers, text)


def redact(text: str | None, secrets: Iterable[str] = ()) -> str | None:
    """Mask every known secret in `text`, then any private-key block. None stays None."""
    if text is None:
        return None
    result = redact_private_keys(text)
    # Longest first, so a secret that contains another one is masked as a whole.
    for secret in sorted({s for s in secrets if s and s.strip()}, key=len, reverse=True):
        result = result.replace(secret, mask(secret))
        stripped = secret.strip()
        if stripped != secret:
            result = result.replace(stripped, mask(stripped))
    return result


def secret_digest(secret: str) -> str:
    """Stable, non-reversible key evidence for fingerprints."""
    return hashlib.sha256(secret.strip().encode("utf-8")).hexdigest()
