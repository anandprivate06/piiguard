from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pii_scrub import (
    NameListDetector,
    NERCallbackDetector,
    Pack,
    RegexDetector,
    Scrubber,
    get_pack,
    list_packs,
    register_pack,
    scrub,
    spacy_callback,
)
from pii_scrub.types import Span


def test_name_list_detector() -> None:
    r = scrub(
        "Met Anand Mishra and anand today; Anandpur is a place.", names=["Anand Mishra", "Anand"]
    )
    assert r.text == "Met [PERSON_1] and [PERSON_2] today; Anandpur is a place."


def test_name_list_case_sensitive_and_whitespace() -> None:
    det = NameListDetector(["Riya Sen"], case_sensitive=True)
    assert [s.start for s in det.find("riya sen / Riya   Sen")] == [11]


def test_name_list_from_file(tmp_path: Path) -> None:
    p = tmp_path / "names.txt"
    p.write_text("# comment\nPriya\n\nRahul Verma\n", encoding="utf-8")
    det = NameListDetector.from_file(p)
    found = list(det.find("Priya met Rahul Verma"))
    assert [(s.start, s.end) for s in found] == [(0, 5), (10, 21)]


def test_empty_name_list() -> None:
    assert list(NameListDetector([]).find("anything")) == []


def test_ner_callback() -> None:
    def fake_ner(text: str) -> list[tuple[int, int, str]]:
        i = text.index("Maria")
        return [(i, i + len("Maria Rossi"), "PER"), (0, 3, "ORG")]

    r = scrub("ACME hired Maria Rossi.", ner=fake_ner)
    assert r.text == "ACME hired [PERSON_1]."


def test_ner_callback_out_of_range() -> None:
    det = NERCallbackDetector(lambda t: [(0, 999, "PERSON")])
    with pytest.raises(ValueError):
        list(det.find("short"))


def test_spacy_adapter_duck_typed() -> None:
    ent = SimpleNamespace(start_char=4, end_char=9, label_="PERSON")

    def nlp(text: str) -> Any:
        return SimpleNamespace(ents=[ent])

    cb = spacy_callback(nlp)
    assert cb("Hi Alice!") == [(4, 9, "PERSON")]


def test_builtin_packs_listed() -> None:
    names = [p.name for p in list_packs()]
    assert {"core", "in", "us", "eu"} <= set(names)
    assert get_pack("india").name == "in"
    assert get_pack("UK").name == "eu"


def test_register_custom_pack() -> None:
    emp = RegexDetector(
        name="acme.employee_id", entity_type="EMPLOYEE_ID", pattern=r"\bEMP-\d{6}\b", score=0.9
    )
    register_pack(Pack(name="acme-test", detectors=[emp], description="test"), replace=True)
    r = scrub("ticket for EMP-123456", packs=["acme-test"])
    assert r.text == "ticket for [EMPLOYEE_ID_1]"
    with pytest.raises(ValueError):
        register_pack(Pack(name="acme-test", detectors=[emp]))


def test_custom_detector_protocol() -> None:
    class Shouty:
        name = "test.shouty"
        entity_type = "SHOUT"

        def find(self, text: str) -> Iterator[Span]:
            i = text.find("HEY")
            if i >= 0:
                yield Span(i, i + 3, self.entity_type, self.name, 0.5)

    assert Scrubber(detectors=[Shouty()]).scrub("oh HEY").text == "oh [SHOUT_1]"


def test_regex_detector_requires_context_pattern() -> None:
    with pytest.raises(ValueError):
        RegexDetector(name="x", entity_type="X", pattern="x", context_required=True)
