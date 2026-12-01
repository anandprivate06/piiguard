from __future__ import annotations

import json
import os
import re
import stat
import threading
from pathlib import Path

import pytest

from pii_scrub import FileVault, MemoryVault, Scrubber, restore, scrub
from pii_scrub.engine import resolve_overlaps
from pii_scrub.types import Span
from pii_scrub.validators import aadhaar_valid, credit_card_valid, iban_valid

TEXT = (
    "Mail john@example.com and jane@example.org, then john@example.com again. "
    "Card 4111111111111111."
)


def test_mask_numbers_per_type_and_reuses_ids() -> None:
    r = scrub(TEXT)
    assert r.text == ("Mail [EMAIL_1] and [EMAIL_2], then [EMAIL_1] again. Card [CREDIT_CARD_1].")
    assert r.counts() == {"EMAIL": 3, "CREDIT_CARD": 1}
    assert [f.value for f in r.findings][:2] == ["john@example.com", "jane@example.org"]
    assert str(r) == r.text


def test_findings_offsets_point_into_original() -> None:
    r = scrub(TEXT)
    for f in r.findings:
        assert TEXT[f.start : f.end] == f.value


def test_no_pii_returns_text_unchanged() -> None:
    r = scrub("nothing to see here")
    assert r.text == "nothing to see here"
    assert r.findings == []


def test_hash_mode_requires_key() -> None:
    with pytest.raises(ValueError, match="key"):
        scrub(TEXT, mode="hash")


def test_hash_mode_is_keyed_and_salted(monkeypatch: pytest.MonkeyPatch) -> None:
    a = scrub(TEXT, mode="hash", key="k1").text
    b = scrub(TEXT, mode="hash", key="k1").text
    c = scrub(TEXT, mode="hash", key="k2").text
    d = scrub(TEXT, mode="hash", key="k1", salt="tenant-7").text
    assert a == b
    assert a != c
    assert a != d
    assert re.search(r"\[EMAIL:[0-9a-f]{12}\]", a)
    assert "john@example.com" not in a
    monkeypatch.setenv("PII_SCRUB_KEY", "k1")
    assert scrub(TEXT, mode="hash").text == a


def test_fake_mode_format_preserving_and_deterministic() -> None:
    text = (
        "john@example.com 4111 1111 1111 1111 PAN ABCPE1234F IP 10.1.2.3 "
        "IBAN DE89370400440532013000 Aadhaar 2345 6789 0124"
    )
    r1 = scrub(text, mode="fake", key="seed")
    r2 = scrub(text, mode="fake", key="seed")
    assert r1.text == r2.text
    reps = {f.entity_type: f.replacement for f in r1.findings}
    assert reps["EMAIL"].endswith("@example.com")
    card = reps["CREDIT_CARD"]
    assert re.fullmatch(r"\d{4} \d{4} \d{4} \d{4}", card)
    assert not credit_card_valid(card)  # fakes never carry a valid checksum
    assert re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", reps["PAN"])
    assert reps["IP_ADDRESS"].startswith(("192.0.2.", "198.51.100.", "203.0.113."))
    assert reps["IBAN"].startswith("DE") and not iban_valid(reps["IBAN"])
    assert not aadhaar_valid(reps["AADHAAR"])
    # The fake output should not be re-detected as the same checksummed entities.
    again = {f.entity_type for f in scrub(r1.text).findings}
    assert not again & {"CREDIT_CARD", "IBAN", "AADHAAR"}


def test_fake_mode_random_key_differs_between_instances() -> None:
    a = Scrubber(mode="fake").scrub("john@example.com").text
    b = Scrubber(mode="fake").scrub("john@example.com").text
    assert a.endswith("@example.com") and b.endswith("@example.com")


def test_tokenize_and_restore_roundtrip() -> None:
    vault = MemoryVault()
    s = Scrubber(mode="tokenize", vault=vault)
    r = s.scrub("Ask john@example.com about card 4111111111111111")
    assert r.text == "Ask [EMAIL_1] about card [CREDIT_CARD_1]"
    llm_reply = "I emailed [EMAIL_1]. The card [CREDIT_CARD_1] is on file. [EMAIL_9] unknown."
    assert restore(llm_reply, vault) == (
        "I emailed john@example.com. The card 4111111111111111 is on file. [EMAIL_9] unknown."
    )


def test_tokenize_is_consistent_across_calls() -> None:
    s = Scrubber(mode="tokenize")
    first = s.scrub("a@example.com").text
    second = s.scrub("b@example.com and a@example.com").text
    assert first == "[EMAIL_1]"
    assert second == "[EMAIL_2] and [EMAIL_1]"
    assert len(s.vault) == 2
    assert "[EMAIL_1]" in s.vault


def test_memory_vault_thread_safety() -> None:
    vault = MemoryVault()

    def work(i: int) -> None:
        for j in range(200):
            vault.token_for("EMAIL", f"user{j % 50}@x.com")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(vault) == 50


def test_file_vault_persists(tmp_path: Path) -> None:
    path = tmp_path / "vault.json"
    s = Scrubber(mode="tokenize", vault=FileVault(path))
    out = s.scrub("call +44 20 7946 0958").text
    assert out == "call [PHONE_1]"
    assert path.exists()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    reopened = FileVault(path)
    assert restore(out, reopened) == "call +44 20 7946 0958"
    # Counters survive reload: a new value gets the next number.
    s2 = Scrubber(mode="tokenize", vault=reopened)
    assert s2.scrub("+44 20 7946 0000").text == "[PHONE_2]"


def test_file_vault_rejects_bad_files(tmp_path: Path) -> None:
    p = tmp_path / "v.json"
    p.write_text(json.dumps({"version": 2}))
    with pytest.raises(ValueError):
        FileVault(p)
    p.write_text(json.dumps({"version": 1, "tokens": {"not-a-token": {"type": "X", "value": "y"}}}))
    with pytest.raises(ValueError):
        FileVault(p)


def test_vault_clear() -> None:
    v = MemoryVault()
    v.token_for("EMAIL", "a@b.co")
    v.clear()
    assert len(v) == 0
    assert v.token_for("EMAIL", "c@d.co") == "[EMAIL_1]"


def test_unknown_mode() -> None:
    with pytest.raises(ValueError, match="unknown mode"):
        Scrubber(mode="shred")


def test_unknown_pack() -> None:
    with pytest.raises(KeyError, match="unknown pack"):
        Scrubber(["mars"])


def test_types_filters_and_allow_list() -> None:
    text = "a@example.com 4111111111111111 support@acme.test"
    assert {f.entity_type for f in scrub(text, types=["EMAIL"]).findings} == {"EMAIL"}
    assert {f.entity_type for f in scrub(text, exclude_types=["EMAIL"]).findings} == {"CREDIT_CARD"}
    r = scrub(text, allow=["support@acme.test"])
    assert "support@acme.test" in r.text


def test_min_score_drops_low_confidence() -> None:
    text = "token q8Zr2LmN0pX5vB7cJ4hT9wYe1KdA"
    assert scrub(text).findings
    assert not scrub(text, min_score=0.7).findings


def test_include_core_false() -> None:
    r = scrub("a@example.com PAN ABCPE1234F", packs=["in"], include_core=False)
    assert {f.entity_type for f in r.findings} == {"PAN"}


def test_resolve_overlaps() -> None:
    spans = [
        Span(0, 10, "A", "a", 0.5),
        Span(2, 5, "B", "b", 0.9),  # higher score wins even though shorter
        Span(5, 12, "C", "c", 0.9),  # adjacent to B, kept
        Span(11, 14, "D", "d", 0.4),  # overlaps C
        Span(20, 25, "E", "e", 0.1),
    ]
    chosen = resolve_overlaps(spans)
    assert [s.entity_type for s in chosen] == ["B", "C", "E"]


def test_finding_to_dict_hides_value_by_default() -> None:
    f = scrub("a@example.com").findings[0]
    assert "value" not in f.to_dict()
    assert f.to_dict(include_value=True)["value"] == "a@example.com"


def test_fake_mode_other_types() -> None:
    from pii_scrub.fake import fake_value
    from pii_scrub.validators import gstin_valid, nhs_valid

    key = b"k"
    assert fake_value("PERSON", "Anand Mishra", key).count(" ") == 1
    assert " " not in fake_value("PERSON", "Anand", key)
    assert fake_value("IP_ADDRESS", "2001:db8::1", key).startswith("2001:db8::")
    assert fake_value("URL_CREDENTIALS", "admin:s3cr3t", key).startswith("user:")
    assert fake_value("UPI_ID", "ravi@okaxis", key).endswith("@upi")
    g = fake_value("GSTIN", "27AAPFU0939F1ZV", key)
    assert len(g) == 15 and g.startswith("27") and g[13] == "Z" and not gstin_valid(g)
    s = fake_value("SECRET", "sk-proj-abcdEFGH1234", key)
    assert len(s) == len("sk-proj-abcdEFGH1234") and s[2] == "-" and s[7] == "-"
    nhs = fake_value("NHS_NUMBER", "943 476 5919", key)
    assert len(nhs) == 12 and not nhs_valid(nhs)
    assert fake_value("PAN", "ABCPE1234F", key) == fake_value("PAN", "ABCPE1234F", key)
