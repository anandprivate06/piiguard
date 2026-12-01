"""Country-independent detectors: email, phone, cards, IBAN, IPs, credentials, secrets, DOB."""

from __future__ import annotations

from ..detectors import Detector, RegexDetector
from ..validators import (
    credit_card_valid,
    digits_only,
    high_entropy_secret,
    iban_valid,
    ipv4_valid,
    ipv6_valid,
    plausible_birth_date,
)
from .base import Pack

EMAIL = RegexDetector(
    name="core.email",
    entity_type="EMAIL",
    pattern=(
        r"(?<![\w.+%-])"
        r"(?P<value>[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_%+-])?"
        r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
        r"(?![\w-])"
    ),
    score=0.9,
    validator=lambda v: ".." not in v.split("@", 1)[0] and len(v) <= 254,
)


def _e164_ok(value: str) -> bool:
    n = len(digits_only(value))
    return 8 <= n <= 15


# International format: a leading "+" (or "00") and 8-15 digits, separators allowed.
PHONE_E164 = RegexDetector(
    name="core.phone_e164",
    entity_type="PHONE",
    pattern=(
        r"(?<![\w+])(?P<value>(?:\+|\b00)[1-9]\d{0,3}(?:[ .\-]?\(?\d{1,4}\)?){2,6}\d?)(?![\w])"
    ),
    score=0.7,
    validator=_e164_ok,
)

CREDIT_CARD = RegexDetector(
    name="core.credit_card",
    entity_type="CREDIT_CARD",
    pattern=r"(?<![\d\-])(?P<value>\d(?:[ \-]?\d){12,18})(?![\d\-])",
    score=0.95,
    validator=credit_card_valid,
)

IBAN = RegexDetector(
    name="core.iban",
    entity_type="IBAN",
    pattern=r"\b(?P<value>[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30})\b",
    score=0.95,
    validator=iban_valid,
)

IPV4 = RegexDetector(
    name="core.ipv4",
    entity_type="IP_ADDRESS",
    # Not preceded/followed by another dotted number (avoids version strings like 1.2.3.4.5).
    pattern=r"(?<![\w.])(?P<value>(?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d)",
    score=0.85,
    validator=ipv4_valid,
)

IPV6 = RegexDetector(
    name="core.ipv6",
    entity_type="IP_ADDRESS",
    pattern=(
        r"(?<![\w:.])(?P<value>"
        r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,6}(?::[0-9A-Fa-f]{1,4}){1,6}"
        r"|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}"
        r"|::(?:ffff(?::0{1,4})?:)?(?:\d{1,3}\.){3}\d{1,3}"
        r")(?![\w:])"
    ),
    score=0.85,
    validator=lambda v: ipv6_valid(v) and v.count(":") >= 2,
)

# Only the user:password part is reported, so the host stays readable.
URL_CREDENTIALS = RegexDetector(
    name="core.url_credentials",
    entity_type="URL_CREDENTIALS",
    pattern=(
        r"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://"
        r"(?P<value>[^\s:/@?#\[\]]+:[^\s@/?#]+)@[^\s/@]+"
    ),
    score=0.97,
)

_KEY_PATTERNS = (
    ("core.key_private_block",
     r"(?P<value>-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)"),  # noqa: E501
    ("core.key_openai_anthropic", r"(?<![\w-])(?P<value>sk-(?:[A-Za-z0-9]+-)*[A-Za-z0-9_\-]{20,})"),
    ("core.key_github", r"(?<!\w)(?P<value>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"),  # noqa: E501
    ("core.key_aws_access_key_id", r"(?<![A-Z0-9])(?P<value>(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])"),  # noqa: E501
    ("core.key_slack", r"(?<!\w)(?P<value>xox[abposre]-[A-Za-z0-9\-]{10,})"),
    ("core.key_google", r"(?<!\w)(?P<value>AIza[0-9A-Za-z_\-]{35})"),
    ("core.key_stripe", r"(?<!\w)(?P<value>(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,})"),
    ("core.key_jwt", r"(?<![\w-])(?P<value>eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"),  # noqa: E501
)  # fmt: skip

API_KEYS: list[Detector] = [
    RegexDetector(name=name, entity_type="SECRET", pattern=pat, score=0.98)
    for name, pat in _KEY_PATTERNS
]

# "password: hunter2", "api_key=...", "token: '...'" -> the value is a secret.
ASSIGNED_SECRET = RegexDetector(
    name="core.assigned_secret",
    entity_type="SECRET",
    pattern=(
        r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,24}[_\-.]){0,4}"
        r"(?:password|passwd|pwd|pass|secret|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key"
        r"|token|auth)(?:[_\-.][A-Za-z0-9]{1,24}){0,4}"
        r"[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s\"',;]{6,})"
    ),
    score=0.9,
)

HIGH_ENTROPY = RegexDetector(
    name="core.high_entropy",
    entity_type="SECRET",
    pattern=r"(?<![\w+/=\-])(?P<value>[A-Za-z0-9+_\-]{24,}={0,2})(?![\w+/=\-])",
    score=0.6,
    validator=high_entropy_secret,
)

_MONTH = (
    r"(?i:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?"
    r"|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?"
)

DATE_OF_BIRTH = RegexDetector(
    name="core.date_of_birth",
    entity_type="DATE_OF_BIRTH",
    pattern=(
        r"(?<![\w/.\-])(?P<value>"
        r"\d{4}-\d{1,2}-\d{1,2}"
        r"|\d{1,2}[/.\-]\d{1,2}[/.\-](?:\d{4}|\d{2})"
        rf"|\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH},?\s+\d{{4}}"
        rf"|{_MONTH}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}"
        r")(?![\w/\-]|\.\d)"
    ),
    flags=0,
    score=0.85,
    validator=plausible_birth_date,
    context=(
        r"\b(?:d\.?\s?o\.?\s?b|date\s+of\s+birth|birth\s*date|birthdate|birthday|born(?:\s+on)?"
        r"|geburtsdatum|fecha\s+de\s+nacimiento|date\s+de\s+naissance)\b|जन्म"
    ),
    context_required=True,
    context_window=40,
)

CORE_DETECTORS: list[Detector] = [
    EMAIL,
    PHONE_E164,
    CREDIT_CARD,
    IBAN,
    IPV4,
    IPV6,
    URL_CREDENTIALS,
    *API_KEYS,
    ASSIGNED_SECRET,
    HIGH_ENTROPY,
    DATE_OF_BIRTH,
]

CORE_PACK = Pack(
    name="core",
    description="Country-independent: email, phone, cards, IBAN, IPs, credentials, secrets, DOB",
    detectors=CORE_DETECTORS,
)
