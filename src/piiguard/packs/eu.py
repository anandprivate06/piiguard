"""EU / UK pack: UK National Insurance number, NHS number, EU VAT numbers (format only)."""

from __future__ import annotations

from ..detectors import Detector, RegexDetector
from ..validators import nhs_valid
from .base import Pack

# First letter excludes D F I Q U V; second excludes D F I O Q U V; some prefixes are
# never issued (BG GB KN NK NT TN ZZ). Suffix A-D.
UK_NINO = RegexDetector(
    name="uk.nino",
    entity_type="UK_NINO",
    pattern=(
        r"\b(?P<value>(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]"
        r" ?\d{2} ?\d{2} ?\d{2} ?[A-D])\b"
    ),
    score=0.9,
    context=r"\b(?:ni|nino|national\s+insurance)\b",
)

# NHS numbers are ten digits with a mod-11 check digit. Ten-digit strings are common
# (phone numbers, order IDs), so NHS-related context is required.
NHS_NUMBER = RegexDetector(
    name="uk.nhs",
    entity_type="NHS_NUMBER",
    pattern=r"(?<![\d\-])(?P<value>\d{3}(?P<sep>[ \-]?)\d{3}(?P=sep)\d{4})(?![\d\-])",
    score=0.92,
    validator=nhs_valid,
    context=r"\bnhs\b|\bhealth\s+service\b|\bpatient\s+(?:no|number|id)\b",
    context_required=True,
    context_window=50,
)

# Format-level patterns per member state (no per-country checksums in v0.1).
_VAT_FORMATS = (
    r"AT ?U\d{8}",
    r"BE ?[01]\d{9}",
    r"BG ?\d{9,10}",
    r"CY ?\d{8}[A-Z]",
    r"CZ ?\d{8,10}",
    r"DE ?\d{9}",
    r"DK ?\d{8}",
    r"EE ?\d{9}",
    r"EL ?\d{9}",
    r"ES ?[A-Z0-9]\d{7}[A-Z0-9]",
    r"FI ?\d{8}",
    r"FR ?[A-HJ-NP-Z0-9]{2}\d{9}",
    r"HR ?\d{11}",
    r"HU ?\d{8}",
    r"IE ?\d[A-Z0-9+*]\d{5}[A-Z]{1,2}",
    r"IT ?\d{11}",
    r"LT ?(?:\d{9}|\d{12})",
    r"LU ?\d{8}",
    r"LV ?\d{11}",
    r"MT ?\d{8}",
    r"NL ?\d{9}B\d{2}",
    r"PL ?\d{10}",
    r"PT ?\d{9}",
    r"RO ?\d{2,10}",
    r"SE ?\d{10}01",
    r"SI ?\d{8}",
    r"SK ?\d{10}",
    r"XI ?(?:\d{9}|\d{12})",
    r"GB ?(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})",
)

EU_VAT = RegexDetector(
    name="eu.vat",
    entity_type="EU_VAT",
    pattern=rf"\b(?P<value>(?:{'|'.join(_VAT_FORMATS)}))\b",
    score=0.85,
    context=r"\b(?:vat|ust-?id|tva|iva|btw|mwst|moms|alv|dph|dic|nip)\b",
)

EU_DETECTORS: list[Detector] = [UK_NINO, NHS_NUMBER, EU_VAT]

EU_PACK = Pack(
    name="eu",
    description="EU / UK: UK NINO, NHS number (mod 11), EU VAT number formats",
    detectors=EU_DETECTORS,
    aliases=("uk", "gb"),
)
