from __future__ import annotations

import pytest

from pii_scrub import validators as v


@pytest.mark.parametrize(
    "num",
    [
        "4111111111111111",  # Visa test
        "4012888888881881",
        "5555555555554444",  # Mastercard
        "2223003122003222",  # Mastercard 2-series
        "378282246310005",  # Amex
        "6011111111111117",  # Discover
        "3530111333300000",  # JCB
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
    ],
)
def test_credit_card_valid(num: str) -> None:
    assert v.credit_card_valid(num)


@pytest.mark.parametrize(
    "num",
    [
        "4111111111111112",  # Luhn fails
        "1234567812345678",  # bad prefix + Luhn
        "0000000000000000",  # all same digit
        "4111111111",  # too short
        "41111111111111111111",  # too long
        "9111111111111111",  # unknown prefix
    ],
)
def test_credit_card_invalid(num: str) -> None:
    assert not v.credit_card_valid(num)


@pytest.mark.parametrize(
    "iban",
    [
        "GB82WEST12345698765432",
        "GB82 WEST 1234 5698 7654 32",
        "DE89370400440532013000",
        "FR1420041010050500013M02606",
        "NL91ABNA0417164300",
        "ES9121000418450200051332",
        "CH9300762011623852957",
    ],
)
def test_iban_valid(iban: str) -> None:
    assert v.iban_valid(iban)


@pytest.mark.parametrize(
    "iban",
    [
        "GB83WEST12345698765432",  # check digits wrong
        "DE89370400440532013001",  # body altered
        "GB82WEST1234569876543",  # wrong length for GB
        "XX82WEST12345698765432",  # unknown country
        "GBAAWEST12345698765432",  # non-numeric check digits
    ],
)
def test_iban_invalid(iban: str) -> None:
    assert not v.iban_valid(iban)


def test_verhoeff_reference_vector() -> None:
    # Standard worked example: check digit for 236 is 3.
    assert v.verhoeff_check_digit("236") == "3"
    assert v.verhoeff_valid("2363")
    assert not v.verhoeff_valid("2364")


@pytest.mark.parametrize("payload", ["23456789012", "98765432101", "50000000001", "77712345678"])
def test_aadhaar_generated(payload: str) -> None:
    full = payload + v.verhoeff_check_digit(payload)
    assert v.aadhaar_valid(full)
    bad = payload + str((int(full[-1]) + 1) % 10)
    assert not v.aadhaar_valid(bad)


@pytest.mark.parametrize("num", ["012345678901", "123456789012", "222222222222", "23456789"])
def test_aadhaar_structural_rejects(num: str) -> None:
    assert not v.aadhaar_valid(num)


def test_gstin_known_and_generated() -> None:
    assert v.gstin_valid("27AAPFU0939F1ZV")
    body = "29ABCDE1234F1Z"
    assert v.gstin_valid(body + v.gstin_check_char(body))


@pytest.mark.parametrize(
    "g",
    [
        "27AAPFU0939F1ZW",  # wrong check char
        "00AAPFU0939F1ZV",  # bad state code
        "45AAPFU0939F1ZV",  # bad state code
        "27AAPFU0939F1Z",  # too short
        "27aapfu0939f1z!",  # junk
    ],
)
def test_gstin_invalid(g: str) -> None:
    assert not v.gstin_valid(g)


@pytest.mark.parametrize("ssn", ["536-22-1234", "001-01-0001", "772-45-6789", "536221234"])
def test_ssn_valid(ssn: str) -> None:
    assert v.ssn_valid(ssn)


@pytest.mark.parametrize(
    "ssn",
    [
        "000-12-3456",  # area 000
        "666-12-3456",  # area 666
        "900-12-3456",  # area 9xx (ITIN range)
        "999-12-3456",
        "123-00-4567",  # group 00
        "123-45-0000",  # serial 0000
        "078-05-1120",  # famous wallet SSN
        "219-09-9999",  # advertising SSN
        "123-45-6789",  # sample value
        "12-345-6789",
    ],
)
def test_ssn_invalid(ssn: str) -> None:
    assert not v.ssn_valid(ssn)


def test_nhs() -> None:
    assert v.nhs_valid("943 476 5919")
    assert v.nhs_valid("9434765919")
    assert not v.nhs_valid("9434765918")
    assert not v.nhs_valid("1111111111")
    # A payload whose computed check digit is 10 can never be valid.
    payload = next(
        f"{n:09d}"
        for n in range(100000000, 100001000)
        if 11 - sum(int(c) * (10 - i) for i, c in enumerate(f"{n:09d}")) % 11 == 10
    )
    assert not any(v.nhs_valid(payload + d) for d in "0123456789")


def test_ip_validators() -> None:
    assert v.ipv4_valid("10.0.0.1")
    assert not v.ipv4_valid("256.1.1.1")
    assert not v.ipv4_valid("1.2.3")
    assert v.ipv6_valid("2001:db8::1")
    assert v.ipv6_valid("fe80::1ff:fe23:4567:890a")
    assert not v.ipv6_valid("::")
    assert not v.ipv6_valid("12:30:45")


def test_entropy() -> None:
    assert v.shannon_entropy("") == 0
    assert v.shannon_entropy("aaaa") == 0
    assert v.shannon_entropy("abcd") == pytest.approx(2.0)


@pytest.mark.parametrize("token", ["Xk9pL2mQ7vR4tY8wZ3nB6cF1", "q8Zr2LmN0pX5vB7cJ4hT9wYe1KdA"])
def test_high_entropy_positive(token: str) -> None:
    assert v.high_entropy_secret(token)


@pytest.mark.parametrize(
    "token",
    [
        "550e8400-e29b-41d4-a716-446655440000",  # UUID
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA-1 hex
        "AbstractSingletonProxyFactoryBean2",  # identifier
        "HTTPServerErrorCode500Handler",
        "getUserById2ForAdminPanel3",
        "IMG20231105WA0012ScreenshotX",  # filename with date
        "short1A",
        "alllowercaseletters12345678",
    ],
)
def test_high_entropy_negative(token: str) -> None:
    assert not v.high_entropy_secret(token)


@pytest.mark.parametrize(
    "d",
    [
        "12/03/1990",
        "1990-03-12",
        "03/12/1990",
        "31.12.1985",
        "12 March 1990",
        "March 12, 1990",
        "1st Jan 2001",
        "05-06-88",
    ],
)
def test_birth_date_plausible(d: str) -> None:
    assert v.plausible_birth_date(d)


@pytest.mark.parametrize(
    "d",
    [
        "31/02/1990",
        "13/13/1990",
        "12/03/1850",
        "12/03/2999",
        "32 March 1990",
        "Foo 12, 1990",
        "1990-13-01",
        "12/03/199",
    ],
)
def test_birth_date_implausible(d: str) -> None:
    assert not v.plausible_birth_date(d)
