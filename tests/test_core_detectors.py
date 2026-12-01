"""Positive and negative fixtures for the country-independent core pack."""

from __future__ import annotations

import pytest

from .conftest import detect, types_found

CORE = ["core"]


def only(text: str) -> list[tuple[str, str]]:
    return detect(text, CORE)


# ----------------------------------------------------------------- email
@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("mail john.doe@example.com now", "john.doe@example.com"),
        ("<a+tag@sub.domain.co.uk>", "a+tag@sub.domain.co.uk"),
        ("x_y-z@my-host.io.", "x_y-z@my-host.io"),
        ("UPPER@EXAMPLE.ORG", "UPPER@EXAMPLE.ORG"),
        ("email:priya.sharma99@gmail.com,", "priya.sharma99@gmail.com"),
    ],
)
def test_email_positive(text: str, value: str) -> None:
    assert ("EMAIL", value) in only(text)


@pytest.mark.parametrize(
    "text",
    [
        "no at sign here example.com",
        "user@localhost",  # no TLD
        "a..b@example.com",  # consecutive dots in local part
        "@handle on twitter",
        "version 1.2@3",
        "foo@bar.c",  # 1-letter TLD
    ],
)
def test_email_negative(text: str) -> None:
    assert "EMAIL" not in types_found(text, CORE)


# ----------------------------------------------------------------- phone (E.164)
@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("call +14155550132 today", "+14155550132"),
        ("tel: +44 20 7946 0958", "+44 20 7946 0958"),
        ("+49-30-901820", "+49-30-901820"),
        ("+33 1 23 45 67 89.", "+33 1 23 45 67 89"),
        ("intl 0044 20 7946 0958", "0044 20 7946 0958"),
    ],
)
def test_phone_e164_positive(text: str, value: str) -> None:
    assert ("PHONE", value) in only(text)


@pytest.mark.parametrize(
    "text",
    [
        "the +5 bonus",
        "score +1234",  # too few digits
        "+1234567890123456789",  # too many digits
        "version 2.1.3",
    ],
)
def test_phone_e164_negative(text: str) -> None:
    assert "PHONE" not in types_found(text, CORE)


# ----------------------------------------------------------------- credit cards
@pytest.mark.parametrize(
    "card",
    [
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "4111111111111111",
        "5555555555554444",
        "378282246310005",
        "3782 822463 10005",
        "6011111111111117",
    ],
)
def test_card_positive(card: str) -> None:
    assert ("CREDIT_CARD", card) in only(f"card: {card}.")


@pytest.mark.parametrize(
    "text",
    [
        "card 4111 1111 1111 1112",  # Luhn failure
        "order 1234567812345678",  # Luhn failure, bad prefix
        "0000 0000 0000 0000",
        "phone 4111111111",  # too short
        "id 41111111111111111111",  # too long
    ],
)
def test_card_negative(text: str) -> None:
    assert "CREDIT_CARD" not in types_found(text, CORE)


# ----------------------------------------------------------------- IBAN
@pytest.mark.parametrize(
    "iban",
    [
        "GB82 WEST 1234 5698 7654 32",
        "GB82WEST12345698765432",
        "DE89370400440532013000",
        "NL91ABNA0417164300",
        "FR1420041010050500013M02606",
    ],
)
def test_iban_positive(iban: str) -> None:
    assert ("IBAN", iban) in only(f"pay to {iban} please")


@pytest.mark.parametrize(
    "text",
    ["IBAN GB83 WEST 1234 5698 7654 32", "DE89370400440532013001", "XX00 1234 5678 9012 34"],
)
def test_iban_negative(text: str) -> None:
    assert "IBAN" not in types_found(text, CORE)


# ----------------------------------------------------------------- IP addresses
@pytest.mark.parametrize(
    "ip",
    [
        "192.168.1.10",
        "8.8.8.8",
        "10.0.0.255",
        "2001:db8::8a2e:370:7334",
        "fe80::1",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "::1",
    ],
)
def test_ip_positive(ip: str) -> None:
    assert ("IP_ADDRESS", ip) in only(f"host {ip} is up")


@pytest.mark.parametrize(
    "text",
    [
        "version 1.2.3.4.5",  # dotted version string
        "999.1.1.1",  # out of range
        "1.2.3",  # too few octets
        "meeting at 12:30:45",  # time, not IPv6
        "ratio 3:2",
        "C++::std",
    ],
)
def test_ip_negative(text: str) -> None:
    assert "IP_ADDRESS" not in types_found(text, CORE)


# ----------------------------------------------------------------- URL credentials
@pytest.mark.parametrize(
    ("url", "creds"),
    [
        ("postgres://admin:s3cr3t@db.internal:5432/app", "admin:s3cr3t"),
        ("https://user:p%40ss@example.com/path", "user:p%40ss"),
        ("redis://default:hunter2@cache:6379", "default:hunter2"),
        ("amqp://guest:guest@rabbit/", "guest:guest"),
    ],
)
def test_url_credentials_positive(url: str, creds: str) -> None:
    found = only(f"conn={url}")
    assert ("URL_CREDENTIALS", creds) in found


@pytest.mark.parametrize(
    "text",
    ["https://example.com/a:b@c", "https://user@example.com", "http://example.com:8080/x"],
)
def test_url_credentials_negative(text: str) -> None:
    assert "URL_CREDENTIALS" not in types_found(text, CORE)


def test_url_credentials_keeps_host() -> None:
    from pii_scrub import scrub

    out = scrub("postgres://admin:s3cr3t@db.internal:5432/app", packs=[]).text
    assert out == "postgres://[URL_CREDENTIALS_1]@db.internal:5432/app"


# ----------------------------------------------------------------- API keys / secrets
@pytest.mark.parametrize(
    "key",
    [
        "sk-proj-abcdEFGH1234ijklMNOP5678qrst",
        "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx",
        "sk-abcdefghijklmnopqrstuvwxyz012345",
        "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ",
        "github_pat_11ABCDEFG0123456789_abcdefghijKLMNOP",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-123456789012-abcdefghijkl",
        "AIzaSyA1234567890abcdefghijklmnopqrstuv",
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ],
)
def test_api_key_positive(key: str) -> None:
    assert ("SECRET", key) in only(f"token {key} end")


def test_private_key_block() -> None:
    block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAKC\n-----END RSA PRIVATE KEY-----"
    assert ("SECRET", block) in only(f"key:\n{block}\n")


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("password: hunter2hunter", "hunter2hunter"),
        ('DB_PASSWORD="correct-horse"', "correct-horse"),
        ("api_key=abc123def456", "abc123def456"),
        ("export GITHUB_TOKEN=abc123def456", "abc123def456"),
        (
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
    ],
)
def test_assigned_secret(text: str, value: str) -> None:
    assert ("SECRET", value) in only(text)


def test_high_entropy_token_found() -> None:
    assert ("SECRET", "q8Zr2LmN0pX5vB7cJ4hT9wYe1KdA") in only(
        "blob q8Zr2LmN0pX5vB7cJ4hT9wYe1KdA ok"
    )


@pytest.mark.parametrize(
    "text",
    [
        "sk-short",  # too short for an sk- key
        "commit da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "id 550e8400-e29b-41d4-a716-446655440000",
        "class AbstractSingletonProxyFactoryBean2 extends",
        "AKIA1234",  # truncated
        "the password is long",  # no assignment
        "password: short",  # below 6 chars
        "ghp_tooShort",
    ],
)
def test_secret_negative(text: str) -> None:
    assert "SECRET" not in types_found(text, CORE)


# ----------------------------------------------------------------- date of birth
@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("DOB: 12/03/1990", "12/03/1990"),
        ("D.O.B. 1985-07-21", "1985-07-21"),
        ("Date of birth: 3 March 1979", "3 March 1979"),
        ("born on March 3, 1979 in Pune", "March 3, 1979"),
        ("birthday 05-06-88", "05-06-88"),
        ("जन्म तिथि 15/08/1992", "15/08/1992"),
    ],
)
def test_dob_positive(text: str, value: str) -> None:
    assert ("DATE_OF_BIRTH", value) in only(text)


@pytest.mark.parametrize(
    "text",
    [
        "invoice date 12/03/1990",  # no birth context
        "meeting on 2024-05-01",
        "DOB: 31/02/1990",  # impossible date
        "DOB: 12/03/2999",  # future
        "released 3 March 1979",
    ],
)
def test_dob_negative(text: str) -> None:
    assert "DATE_OF_BIRTH" not in types_found(text, CORE)


# ----------------------------------------------------------------- general traps
@pytest.mark.parametrize(
    "text",
    [
        "The quick brown fox jumps over the lazy dog.",
        "Order #12345 shipped on 2024-01-15, total $199.99.",
        "Python 3.12.1 released; see PEP 8 and RFC 5322.",
        "Coordinates 18.5204, 73.8567 near Pune.",
        "Call function foo(1, 2, 3) with x=42.",
    ],
)
def test_no_false_positives_in_plain_text(text: str) -> None:
    assert detect(text, CORE) == []
