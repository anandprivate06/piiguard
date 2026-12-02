"""US pack: SSN, phone numbers, ZIP+4 in an address context."""

from __future__ import annotations

from ..detectors import Detector, RegexDetector
from ..validators import ssn_valid
from .base import Pack

_SSN_CONTEXT = r"\b(?:ssn|ss#|social\s+security(?:\s+(?:no|number|#))?|tin|itin)\b"

SSN_FORMATTED = RegexDetector(
    name="us.ssn",
    entity_type="SSN",
    pattern=r"(?<![\d\-])(?P<value>\d{3}(?P<sep>[\- ])\d{2}(?P=sep)\d{4})(?![\d\-])",
    score=0.9,
    validator=ssn_valid,
    context=_SSN_CONTEXT,
)

# Nine bare digits only count as an SSN with nearby context.
SSN_BARE = RegexDetector(
    name="us.ssn_bare",
    entity_type="SSN",
    pattern=r"(?<![\d\-])(?P<value>\d{9})(?![\d\-])",
    score=0.85,
    validator=ssn_valid,
    context=_SSN_CONTEXT,
    context_required=True,
)

# NANP: area code and exchange start with 2-9. Requires formatting or a +1 prefix,
# because bare 10-digit runs are too ambiguous; see US_PHONE_BARE for those.
US_PHONE = RegexDetector(
    name="us.phone",
    entity_type="PHONE",
    pattern=(
        r"(?<![\w+])(?P<value>"
        r"(?:\+1[ .\-]?|1[ .\-])?"
        r"(?:\([2-9]\d{2}\)[ .\-]?|[2-9]\d{2}[ .\-])"
        r"[2-9]\d{2}[ .\-]\d{4}"
        r"|\+1[2-9]\d{2}[2-9]\d{6}"
        r")(?![\w\-])"
    ),
    score=0.8,
    context=r"\b(?:phone|tel|call|cell|mobile|fax|contact)\b",
)

US_PHONE_BARE = RegexDetector(
    name="us.phone_bare",
    entity_type="PHONE",
    pattern=r"(?<![\w+])(?P<value>[2-9]\d{2}[2-9]\d{6})(?!\w)",
    score=0.7,
    context=r"\b(?:phone|tel|call|cell|mobile|fax)\b",
    context_required=True,
)

_STATES = (
    "AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|"
    "NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|PR|GU|VI|AS|MP"
)

# ZIP+4 is only reported in an address context: a state code right before it, or
# street / address vocabulary nearby. "Order 12345-6789" is not matched.
ZIP_PLUS4 = RegexDetector(
    name="us.zip_plus4",
    entity_type="ZIP_CODE",
    pattern=r"(?<![\d\-])(?P<value>\d{5}-\d{4})(?![\d\-])",
    score=0.8,
    context=(
        rf"(?-i:\b(?:{_STATES})\b),?\s*$"
        r"|\b(?:street|st\.|avenue|ave\.?|road|rd\.|boulevard|blvd|lane|ln\.|drive|dr\.|suite|ste\.?"
        r"|apt|zip(?:\s*code)?|address|p\.?\s?o\.?\s+box)\b"
    ),
    context_required=True,
    context_window=60,
)

US_DETECTORS: list[Detector] = [SSN_FORMATTED, SSN_BARE, US_PHONE, US_PHONE_BARE, ZIP_PLUS4]

US_PACK = Pack(
    name="us",
    description="United States: SSN (invalid ranges rejected), phone, ZIP+4 in address context",
    detectors=US_DETECTORS,
    aliases=("usa",),
)
