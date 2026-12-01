"""Format-preserving fake values.

Fakes are deterministic for a given key and input, so the same original always
maps to the same fake within a run (and across runs if you pass a fixed key).
Checksummed identifiers (cards, Aadhaar, IBAN, ...) are deliberately generated
with an *invalid* checksum so a fake can never be a real, valid number and will
not be re-detected as PII.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import string

from . import validators as v
from .detectors import Validator

_FIRST = ("Alex", "Sam", "Jordan", "Taylor", "Riya", "Arjun", "Maria", "Chen", "Noor", "Luca")
_LAST = ("Smith", "Garcia", "Sharma", "Khan", "Rossi", "Muller", "Okafor", "Silva", "Lee", "Kaur")


def _rng(key: bytes, entity_type: str, value: str) -> random.Random:
    digest = hmac.new(key, f"{entity_type}\x00{value}".encode(), hashlib.sha256).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _shape(value: str, rng: random.Random) -> str:
    """Replace digits with digits and letters with letters (same case); keep the rest."""
    out = []
    for ch in value:
        if ch.isdigit():
            out.append(rng.choice(string.digits))
        elif ch.isupper() and ch.isascii():
            out.append(rng.choice(string.ascii_uppercase))
        elif ch.islower() and ch.isascii():
            out.append(rng.choice(string.ascii_lowercase))
        else:
            out.append(ch)
    return "".join(out)


def _break_checksum(fake: str, rng: random.Random, is_valid: Validator) -> str:
    """Tweak the last digit until the checksum fails (at most 10 tries)."""
    for _ in range(10):
        if not is_valid(fake):
            return fake
        idx = max(i for i, ch in enumerate(fake) if ch.isdigit())
        fake = fake[:idx] + str((int(fake[idx]) + 1) % 10) + fake[idx + 1 :]
    return fake


_CHECKSUMMED: dict[str, Validator] = {
    "CREDIT_CARD": v.credit_card_valid,
    "AADHAAR": v.aadhaar_valid,
    "NHS_NUMBER": v.nhs_valid,
}


def fake_value(entity_type: str, value: str, key: bytes) -> str:
    rng = _rng(key, entity_type, value)
    if entity_type == "EMAIL":
        return f"user{rng.randrange(10**6):06d}@example.com"
    if entity_type == "PERSON":
        parts = value.split()
        if len(parts) >= 2:
            return f"{rng.choice(_FIRST)} {rng.choice(_LAST)}"
        return rng.choice(_FIRST)
    if entity_type == "IP_ADDRESS":
        if ":" in value:
            return f"2001:db8::{rng.randrange(1, 0xFFFF):x}"
        net = rng.choice(("192.0.2", "198.51.100", "203.0.113"))  # RFC 5737 doc ranges
        return f"{net}.{rng.randrange(1, 255)}"
    if entity_type == "URL_CREDENTIALS":
        return f"user:{_random_token(rng, 12)}"
    if entity_type == "UPI_ID":
        return f"user{rng.randrange(10**6):06d}@upi"
    if entity_type == "IBAN":
        # Keep country + layout, break the mod-97 check digits.
        fake = value[:2] + _shape(value[2:], rng)
        return fake if not v.iban_valid(fake) else fake[:2] + "00" + fake[4:]
    if entity_type == "GSTIN":
        fake = _shape(value, rng)
        fake = value[:2] + fake[2:13] + "Z" + fake[14:]
        if v.gstin_valid(fake):
            alt = "0" if fake[14] != "0" else "1"
            fake = fake[:14] + alt
        return fake
    if entity_type == "SECRET":
        return _shape(value, rng)
    fake = _shape(value, rng)
    validator = _CHECKSUMMED.get(entity_type)
    if validator is not None:
        fake = _break_checksum(fake, rng, validator)
    return fake


def _random_token(rng: random.Random, n: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))
