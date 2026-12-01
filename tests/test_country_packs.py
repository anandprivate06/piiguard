"""Fixtures for the India, US and EU/UK packs."""

from __future__ import annotations

import pytest

from pii_scrub.validators import gstin_check_char, verhoeff_check_digit

from .conftest import detect, nhs_with_check, types_found


def aadhaar(payload: str, sep: str = " ") -> str:
    full = payload + verhoeff_check_digit(payload)
    return sep.join((full[:4], full[4:8], full[8:]))


def bad_aadhaar(payload: str) -> str:
    good = payload + verhoeff_check_digit(payload)
    return good[:-1] + str((int(good[-1]) + 1) % 10)


# ================================================================== India
IN = ["in"]


@pytest.mark.parametrize(
    "value",
    [
        aadhaar("23456789012"),
        aadhaar("98765432101", "-"),
        aadhaar("50000000001", ""),
        aadhaar("77712345678"),
    ],
)
def test_aadhaar_positive(value: str) -> None:
    assert ("AADHAAR", value) in detect(f"Aadhaar no {value}.", IN)


@pytest.mark.parametrize(
    "text",
    [
        f"Aadhaar {bad_aadhaar('23456789012')}",  # Verhoeff failure
        f"Aadhaar {bad_aadhaar('98765432101')}",
        "Aadhaar 0123 4567 8901",  # cannot start with 0
        "Aadhaar 1234 5678 9012",  # cannot start with 1
        "Aadhaar 2345 6789-0124",  # mixed separators
        "ref 2345678901234",  # 13 digits
    ],
)
def test_aadhaar_negative(text: str) -> None:
    assert "AADHAAR" not in types_found(text, IN)


@pytest.mark.parametrize("pan", ["ABCPE1234F", "AAACR5055K", "BNZPM2501F"])
def test_pan_positive(pan: str) -> None:
    assert ("PAN", pan) in detect(f"PAN: {pan}", IN)


@pytest.mark.parametrize(
    "text",
    [
        "ABCDE1234F",  # 4th char D is not a valid holder type
        "abcpe1234f",  # lower case
        "ABCPE12345",  # wrong shape
        "XABCPE1234FY",
    ],  # embedded in a longer token
)
def test_pan_negative(text: str) -> None:
    assert "PAN" not in types_found(text, IN)


def test_gstin_positive() -> None:
    body = "29ABCPE1234F1Z"
    generated = body + gstin_check_char(body)
    for g in ("27AAPFU0939F1ZV", generated):
        assert ("GSTIN", g) in detect(f"GSTIN {g}", IN)


@pytest.mark.parametrize("g", ["27AAPFU0939F1ZW", "99AAPFU0939F1ZA", "40AAPFU0939F1ZV"])
def test_gstin_negative(g: str) -> None:
    assert "GSTIN" not in types_found(f"GSTIN {g}", IN)


@pytest.mark.parametrize(
    "phone",
    [
        "+91 98765 43210",
        "+919876543210",
        "09876543210",
        "98765 43210",
        "9876543210",
        "+91-7012345678",
        "0091 6123456789",
    ],
)
def test_in_mobile_positive(phone: str) -> None:
    assert ("PHONE", phone) in detect(f"mobile {phone}", IN)


@pytest.mark.parametrize(
    "text",
    [
        "call 5876543210",  # Indian mobiles start 6-9
        "id 98765432101",  # 11 digits
        "acct 123456789",
        "+92 9876543210",
    ],  # wrong country code is not an Indian mobile
)
def test_in_mobile_negative(text: str) -> None:
    assert not any(d == "in.mobile" for d in _detectors(text, IN))


def _detectors(text: str, packs: list[str]) -> list[str]:
    from pii_scrub import Scrubber

    return [s.detector for s in Scrubber(packs).detect(text)]


@pytest.mark.parametrize("ifsc", ["SBIN0001234", "HDFC0000123", "ICIC0ABC123"])
def test_ifsc_positive(ifsc: str) -> None:
    assert ("IFSC", ifsc) in detect(f"IFSC: {ifsc}", IN)


@pytest.mark.parametrize("text", ["SBIN1001234", "SBI00001234", "sbin0001234", "SBIN000123"])
def test_ifsc_negative(text: str) -> None:
    assert "IFSC" not in types_found(text, IN)


@pytest.mark.parametrize(
    ("text", "vpa"),
    [
        ("pay ravi@okaxis now", "ravi@okaxis"),
        ("9876543210@ybl", "9876543210@ybl"),
        ("send to priya.s@oksbi", "priya.s@oksbi"),
        ("UPI ID: shop-01@icici", "shop-01@icici"),
        ("my UPI is anita@newbank", "anita@newbank"),  # unknown handle, UPI context
    ],
)
def test_upi_positive(text: str, vpa: str) -> None:
    assert ("UPI_ID", vpa) in detect(text, IN)


@pytest.mark.parametrize(
    "text",
    [
        "email ravi@okaxis.com",  # a domain, not a VPA
        "ping anita@newbank tomorrow",  # unknown handle, no UPI context
        "@ybl",
    ],
)
def test_upi_negative(text: str) -> None:
    assert "UPI_ID" not in types_found(text, IN)


# ================================================================== US
US = ["us"]


@pytest.mark.parametrize("ssn", ["536-22-1234", "772 45 6789", "001-01-0001"])
def test_ssn_positive(ssn: str) -> None:
    assert ("SSN", ssn) in detect(f"record {ssn}", US)


def test_ssn_bare_needs_context() -> None:
    assert ("SSN", "536221234") in detect("SSN: 536221234", US)
    assert "SSN" not in types_found("order 536221234", US)


@pytest.mark.parametrize(
    "text",
    [
        "SSN 000-12-3456",
        "SSN 666-12-3456",
        "SSN 912-12-3456",
        "SSN 123-00-4567",
        "SSN 123-45-0000",
        "SSN 078-05-1120",
        "SSN 536-22 1234",
    ],
)
def test_ssn_negative(text: str) -> None:
    assert "SSN" not in types_found(text, US)


@pytest.mark.parametrize(
    "phone",
    [
        "(415) 555-0132",
        "415-555-0132",
        "415.555.0132",
        "+1 415 555 0132",
        "1-800-555-0199",
        "+14155550132",
    ],
)
def test_us_phone_positive(phone: str) -> None:
    assert ("PHONE", phone) in detect(f"reach me at {phone}", US)


def test_us_phone_bare_needs_context() -> None:
    assert ("PHONE", "4155550132") in detect("phone 4155550132", US)
    assert "PHONE" not in types_found("invoice 4155550132", US)


@pytest.mark.parametrize(
    "text",
    [
        "(115) 555-0132",  # area code cannot start with 1
        "415-155-0132",  # exchange cannot start with 1
        "415-555-01322",
    ],
)
def test_us_phone_negative(text: str) -> None:
    assert "PHONE" not in types_found(text, US)


@pytest.mark.parametrize(
    "text",
    [
        "1600 Pennsylvania Ave NW, Washington, DC 20500-0003",
        "350 Fifth Avenue, New York, NY 10118-0110",
        "ZIP code: 94105-1804",
    ],
)
def test_zip4_positive(text: str) -> None:
    assert "ZIP_CODE" in types_found(text, US)


@pytest.mark.parametrize("text", ["Order 12345-6789 confirmed", "part no. 20500-0003", "94105"])
def test_zip4_negative(text: str) -> None:
    assert "ZIP_CODE" not in types_found(text, US)


# ================================================================== EU / UK
EU = ["eu"]


@pytest.mark.parametrize("nino", ["AB123456C", "AB 12 34 56 C", "JG103759A"])
def test_nino_positive(nino: str) -> None:
    assert ("UK_NINO", nino) in detect(f"NI number {nino}", EU)


@pytest.mark.parametrize(
    "text",
    [
        "QQ123456C",  # Q not allowed as first letter
        "BG123456A",  # never-issued prefix
        "GB123456A",
        "AO123456A",  # O not allowed as second letter
        "AB123456E",  # suffix must be A-D
        "AB12345C",
    ],
)
def test_nino_negative(text: str) -> None:
    assert "UK_NINO" not in types_found(text, EU)


def test_nhs_positive() -> None:
    generated = nhs_with_check("401023213")
    assert generated is not None
    for value in ("943 476 5919", "943-476-5919", "9434765919", generated):
        assert ("NHS_NUMBER", value) in detect(f"NHS number: {value}", EU)


@pytest.mark.parametrize(
    "text",
    [
        "NHS number 943 476 5918",  # mod-11 failure
        "NHS 1111111111",
        "order 943 476 5919",  # valid checksum but no NHS context
        "NHS 943 476-5919",
    ],  # mixed separators
)
def test_nhs_negative(text: str) -> None:
    assert "NHS_NUMBER" not in types_found(text, EU)


@pytest.mark.parametrize(
    "vat",
    [
        "DE123456789",
        "FR12345678901",
        "NL123456789B01",
        "ATU12345678",
        "IE1234567T",
        "GB123456789",
        "ESX1234567X",
        "IT12345678901",
        "PL1234567890",
    ],
)
def test_eu_vat_positive(vat: str) -> None:
    assert ("EU_VAT", vat) in detect(f"VAT: {vat}", EU)


@pytest.mark.parametrize("text", ["DE12345678", "NL123456789X01", "ZZ123456789", "ATX12345678"])
def test_eu_vat_negative(text: str) -> None:
    assert "EU_VAT" not in types_found(text, EU)


# ================================================================== interactions
def test_card_wins_over_embedded_aadhaar() -> None:
    found = detect("card 4539 1488 0343 6467", None)
    assert found == [("CREDIT_CARD", "4539 1488 0343 6467")]


def test_pan_inside_gstin_reports_gstin_only() -> None:
    assert detect("GSTIN 27AAPFU0939F1ZV", None) == [("GSTIN", "27AAPFU0939F1ZV")]


def test_mixed_document_all_packs() -> None:
    text = (
        "Name on file. Email a@b.co, Aadhaar " + aadhaar("23456789012") + ", SSN 536-22-1234, "
        "NHS number 943 476 5919, IBAN DE89370400440532013000."
    )
    assert types_found(text) >= {"EMAIL", "AADHAAR", "SSN", "NHS_NUMBER", "IBAN"}
