"""India pack: Aadhaar, PAN, GSTIN, mobile numbers, IFSC, UPI VPA."""

from __future__ import annotations

from ..detectors import Detector, RegexDetector
from ..validators import aadhaar_valid, gstin_valid
from .base import Pack

# 12 digits, first digit 2-9, optional 4-4-4 grouping, Verhoeff checksum.
AADHAAR = RegexDetector(
    name="in.aadhaar",
    entity_type="AADHAAR",
    # Not part of a longer digit group sequence (e.g. the tail of a 16-digit card number).
    pattern=(
        r"(?<![\d\-])(?<!\d[ \-])(?P<value>[2-9]\d{3}(?P<sep>[ \-]?)\d{4}(?P=sep)\d{4})"
        r"(?![\d\-]|[ \-]\d)"
    ),
    score=0.9,
    validator=aadhaar_valid,
    context=r"\b(?:aadhaa?r|uid(?:ai)?)\b|आधार",
)

# AAAAA9999A; the 4th letter encodes the holder type (P = person, C = company ...).
PAN = RegexDetector(
    name="in.pan",
    entity_type="PAN",
    pattern=r"\b(?P<value>[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z])\b",
    score=0.9,
    context=r"\b(?:pan|permanent\s+account)\b",
)

# 2-digit state code + PAN + entity number + 'Z' + checksum character.
GSTIN = RegexDetector(
    name="in.gstin",
    entity_type="GSTIN",
    pattern=r"\b(?P<value>\d{2}[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b",
    score=0.96,
    validator=gstin_valid,
)

# Indian mobile: optional +91 / 0091 / 0 prefix, 10 digits starting 6-9, optional 5-5 split.
IN_MOBILE = RegexDetector(
    name="in.mobile",
    entity_type="PHONE",
    pattern=(
        # Not directly after another country code ("+92 98765...").
        r"(?<![\w+])(?<!\+\d[ \-])(?<!\+\d\d[ \-])(?<!\+\d\d\d[ \-])"
        r"(?P<value>(?:(?:\+|00)91[ \-]?|0)?[6-9]\d{4}[ \-]?\d{5})(?![\d\-])"
    ),
    score=0.8,
    context=r"\b(?:mobile|mob|phone|ph|cell|whats\s?app|contact|call)\b",
)

# Bank code (4 letters) + '0' + branch code (6 alphanumerics).
IFSC = RegexDetector(
    name="in.ifsc",
    entity_type="IFSC",
    pattern=r"\b(?P<value>[A-Z]{4}0[A-Z0-9]{6})\b",
    score=0.85,
    context=r"\bifsc\b",
)

# Well-known UPI handles. A VPA with an unknown handle is only reported when
# UPI-related context is nearby (see UPI_CONTEXTUAL).
UPI_HANDLES = (
    "upi", "ybl", "ibl", "axl", "apl", "yapl", "paytm", "pthdfc", "ptsbi", "ptyes",
    "ptaxis", "okaxis", "oksbi", "okhdfcbank", "okicici", "icici", "sbi", "hdfcbank",
    "axisbank", "axisb", "kotak", "kmbl", "yesbank", "yesbankltd", "idfcbank", "idfcfirst",
    "fbl", "federal", "rbl", "indus", "aubank", "barodampay", "unionbank", "pnb", "cnrb",
    "boi", "mahb", "jupiteraxis", "slice", "fam", "freecharge", "airtel", "jio", "ikwik",
    "waicici", "wahdfcbank", "waaxis", "wasbi", "abfspay", "timecosmos", "dbs", "hsbc",
    "sc", "citi", "citigold", "dlb", "kvb", "tjsb", "equitas", "ujjivan", "postbank",
)  # fmt: skip

_UPI_LOCAL = r"[A-Za-z0-9][A-Za-z0-9.\-_]{1,255}"

UPI_KNOWN = RegexDetector(
    name="in.upi_known_handle",
    entity_type="UPI_ID",
    pattern=(
        rf"(?<![\w.\-@])(?P<value>{_UPI_LOCAL}@(?i:{'|'.join(UPI_HANDLES)}))"
        r"(?![\w\-]|\.[A-Za-z])"
    ),
    score=0.92,
)

UPI_CONTEXTUAL = RegexDetector(
    name="in.upi_contextual",
    entity_type="UPI_ID",
    pattern=rf"(?<![\w.\-@])(?P<value>{_UPI_LOCAL}@[A-Za-z][A-Za-z0-9]{{1,63}})(?![\w\-]|\.[A-Za-z])",
    score=0.8,
    context=r"\b(?:upi|vpa|bhim|gpay|google\s*pay|phonepe|paytm|pay\s+to|send\s+to)\b",
    context_required=True,
)

INDIA_DETECTORS: list[Detector] = [
    AADHAAR,
    PAN,
    GSTIN,
    IN_MOBILE,
    IFSC,
    UPI_KNOWN,
    UPI_CONTEXTUAL,
]

INDIA_PACK = Pack(
    name="in",
    description="India: Aadhaar (Verhoeff), PAN, GSTIN (checksum), mobile, IFSC, UPI VPA",
    detectors=INDIA_DETECTORS,
    aliases=("india",),
)
