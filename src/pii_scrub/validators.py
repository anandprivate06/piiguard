"""Checksum and structural validators used by detectors.

Every function takes the raw matched string and returns ``True`` when the value
is structurally valid. They never raise on bad input.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import math
import re
from collections import Counter

_NON_DIGIT = re.compile(r"\D")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]")


def digits_only(value: str) -> str:
    return _NON_DIGIT.sub("", value)


# --------------------------------------------------------------------------- Luhn


def luhn_valid(value: str) -> bool:
    """Luhn (mod 10) check used by payment card numbers."""
    digits = digits_only(value)
    if not digits:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CARD_PREFIXES = re.compile(
    r"^(?:"
    r"4"  # Visa
    r"|5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720"  # Mastercard
    r"|3[47]"  # Amex
    r"|30[0-5]|36|38|39"  # Diners
    r"|35(?:2[89]|[3-8]\d)"  # JCB
    r"|6011|64[4-9]|65"  # Discover
    r"|62|81"  # UnionPay
    r"|60|6521|6522"  # RuPay (subset)
    r"|50|5[6-9]|6[0-9]"  # Maestro (broad)
    r")"
)


def credit_card_valid(value: str) -> bool:
    digits = digits_only(value)
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    if not _CARD_PREFIXES.match(digits):
        return False
    return luhn_valid(digits)


# --------------------------------------------------------------------------- IBAN

# ISO 13616 lengths for registered countries (subset covering SEPA + common others).
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31,
    "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}  # fmt: skip


def iban_valid(value: str) -> bool:
    """ISO 7064 mod 97-10 check plus per-country length."""
    iban = _NON_ALNUM.sub("", value).upper()
    if len(iban) < 15 or len(iban) > 34:
        return False
    country = iban[:2]
    expected = IBAN_LENGTHS.get(country)
    if expected is None or expected != len(iban):
        return False
    if not iban[2:4].isdigit():
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


# --------------------------------------------------------------------------- Verhoeff

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(value: str) -> bool:
    digits = digits_only(value)
    if not digits:
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(payload: str) -> str:
    """Return the Verhoeff check digit for ``payload`` (digits only)."""
    c = 0
    for i, ch in enumerate(reversed(digits_only(payload))):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def aadhaar_valid(value: str) -> bool:
    digits = digits_only(value)
    if len(digits) != 12 or digits[0] in "01":
        return False
    if len(set(digits)) == 1:
        return False
    return verhoeff_valid(digits)


# --------------------------------------------------------------------------- GSTIN

_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_GST_STATE_CODES = {f"{i:02d}" for i in range(1, 39)} | {"97", "99"}


def gstin_check_char(first14: str) -> str:
    total = 0
    for i, ch in enumerate(first14.upper()):
        val = _GST_CHARS.index(ch)
        prod = val * (2 if i % 2 else 1)
        total += prod // 36 + prod % 36
    return _GST_CHARS[(36 - total % 36) % 36]


def gstin_valid(value: str) -> bool:
    v = value.upper()
    if len(v) != 15 or v[:2] not in _GST_STATE_CODES:
        return False
    if any(ch not in _GST_CHARS for ch in v):
        return False
    return gstin_check_char(v[:14]) == v[14]


# --------------------------------------------------------------------------- US SSN

_SSN_KNOWN_INVALID = {"078051120", "219099999", "123456789"}


def ssn_valid(value: str) -> bool:
    """Structural SSN rules (SSA): no 000/666/9xx area, no 00 group, no 0000 serial."""
    d = digits_only(value)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in {"000", "666"} or area[0] == "9":
        return False
    if group == "00" or serial == "0000":
        return False
    if d in _SSN_KNOWN_INVALID:
        return False
    return len(set(d)) != 1


# --------------------------------------------------------------------------- UK NHS


def nhs_valid(value: str) -> bool:
    """NHS number modulus 11 check."""
    d = digits_only(value)
    if len(d) != 10 or len(set(d)) == 1:
        return False
    total = sum(int(d[i]) * (10 - i) for i in range(9))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(d[9])


# --------------------------------------------------------------------------- network


def ipv4_valid(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def ipv6_valid(value: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    # "::" and "::1"-style trivial values are rarely useful PII but loopback is still an
    # address; we only reject the unspecified address.
    return not addr.is_unspecified


# --------------------------------------------------------------------------- entropy


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_HEX_ONLY = re.compile(r"^[0-9a-fA-F-]+$")
_DIGIT_RUN = re.compile(r"\d{6,}")
_WORDISH = re.compile(r"[a-z]{4,}|[A-Z][a-z]{3,}")


def high_entropy_secret(value: str, *, min_length: int = 24, min_entropy: float = 4.0) -> bool:
    """Heuristic for opaque tokens: long, mixed character classes, high entropy.

    Pure hex strings (git SHAs, UUIDs, checksums) are rejected on purpose: they are
    usually identifiers rather than credentials and cause many false positives.
    """
    if len(value) < min_length:
        return False
    if _HEX_ONLY.match(value):
        return False
    has_lower = any(c.islower() for c in value)
    has_upper = any(c.isupper() for c in value)
    digit_count = sum(c.isdigit() for c in value)
    if not (has_lower and has_upper and digit_count >= 2):
        return False
    # Mostly word-like chunks ("Proxy", "handler") means an identifier, not a random token.
    # Uniform random base62 strings of length >= 24 score >= 0.5 here roughly 1% of the time.
    # Long digit runs (dates, counters: IMG20231105...) are rare in random tokens.
    if _DIGIT_RUN.search(value):
        return False
    wordy = sum(len(m) for m in _WORDISH.findall(value))
    if wordy / len(value) >= 0.5:
        return False
    return shannon_entropy(value) >= min_entropy


# --------------------------------------------------------------------------- dates

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "sept": 9, "oct": 10, "nov": 11, "dec": 12,
}  # fmt: skip


def month_number(name: str) -> int | None:
    key = name.lower().rstrip(".")
    if key in _MONTHS:
        return _MONTHS[key]
    return _MONTHS.get(key[:3])


def _plausible(year: int, month: int, day: int) -> bool:
    if year < 100:
        year += 1900 if year > 30 else 2000
    if not 1900 <= year <= _dt.date.today().year:
        return False
    try:
        _dt.date(year, month, day)
    except ValueError:
        return False
    return True


_NUMERIC_DATE = re.compile(r"^(\d{1,4})[/.\-](\d{1,2})[/.\-](\d{1,4})$")
_WORD_DATE_DMY = re.compile(r"^(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})$")
_WORD_DATE_MDY = re.compile(r"^([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})$")


def plausible_birth_date(value: str) -> bool:
    """True if ``value`` parses as a real calendar date in a plausible birth-year range."""
    v = value.strip()
    m = _NUMERIC_DATE.match(v)
    if m:
        a, b, c = (int(x) for x in m.groups())
        if len(m.group(1)) == 4:  # YYYY-MM-DD
            return _plausible(a, b, c)
        if len(m.group(3)) not in (2, 4):
            return False
        # Accept if either DMY or MDY interpretation is a real date.
        return _plausible(c, b, a) or _plausible(c, a, b)
    m = _WORD_DATE_DMY.match(v)
    if m:
        month = month_number(m.group(2))
        return month is not None and _plausible(int(m.group(3)), month, int(m.group(1)))
    m = _WORD_DATE_MDY.match(v)
    if m:
        month = month_number(m.group(1))
        return month is not None and _plausible(int(m.group(3)), month, int(m.group(2)))
    return False
