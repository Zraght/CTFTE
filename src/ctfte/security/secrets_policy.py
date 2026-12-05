"""Secret-quality policy: reject known example values and weak/low-entropy secrets.

Applied by ``Settings`` at start-up. Production enforces the full policy; development/test only
refuse the *known published example values* (so a copied example can never silently become the
real credential).
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter

MIN_SECRET_LENGTH = 32
MIN_UNIQUE_CHARS = 12
MIN_ENTROPY_BITS_PER_CHAR = 3.0

# Values that have been published in this repository, its documentation or are universally guessable.
KNOWN_EXAMPLE_SECRETS: frozenset[str] = frozenset(
    {
        "dev-bootstrap-admin-key-change-me-0123456789",
        "ctfte-development-pepper-not-for-production",
        "change-me", "changeme", "change_me", "password", "secret", "admin", "default", "example", "test",
        "test-admin-key-0123456789abcdef0123456789abcdef",
    }
)
_WEAK_MARKERS = re.compile(r"(change[-_ ]?me|example|placeholder|not[-_ ]for[-_ ]production|default|0123456789|password|secret)", re.I)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


def is_known_example(value: str) -> bool:
    return value.strip().lower() in {v.lower() for v in KNOWN_EXAMPLE_SECRETS}


def secret_problems(name: str, value: str, *, strict: bool = True) -> list[str]:
    """Human-readable problems with ``value`` (never includes the value itself)."""
    problems: list[str] = []
    if is_known_example(value):
        problems.append(f"{name} is a known example/default value and must be replaced by a random secret")
        return problems
    if not strict:
        return problems
    if len(value) < MIN_SECRET_LENGTH:
        problems.append(f"{name} must be at least {MIN_SECRET_LENGTH} characters")
    if len(set(value)) < MIN_UNIQUE_CHARS or shannon_entropy(value) < MIN_ENTROPY_BITS_PER_CHAR:
        problems.append(f"{name} has too little randomness (use e.g. `python scripts/generate_secrets.py`)")
    if _WEAK_MARKERS.search(value):
        problems.append(f"{name} contains a placeholder/guessable fragment")
    return problems


def signing_key_problems(name: str, b64: str) -> list[str]:
    """An Ed25519 seed must be 32 bytes that are not obviously degenerate."""
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return [f"{name} is not valid base64"]
    if len(raw) != 32:
        return [f"{name} must decode to exactly 32 bytes"]
    if len(set(raw)) < 8:
        return [f"{name} looks degenerate (too few distinct bytes); generate it with a CSPRNG"]
    return []
