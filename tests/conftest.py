from __future__ import annotations

import pytest

from pii_scrub import Scrubber


def detect(text: str, packs: list[str] | None = None) -> list[tuple[str, str]]:
    """(entity_type, value) pairs found in ``text``."""
    s = Scrubber(packs)
    return [(sp.entity_type, text[sp.start : sp.end]) for sp in s.detect(text)]


def types_found(text: str, packs: list[str] | None = None) -> set[str]:
    return {t for t, _ in detect(text, packs)}


def nhs_with_check(payload9: str) -> str | None:
    total = sum(int(payload9[i]) * (10 - i) for i in range(9))
    check = 11 - total % 11
    if check == 11:
        check = 0
    if check == 10:
        return None
    return payload9 + str(check)


@pytest.fixture(autouse=True)
def _no_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PII_SCRUB_KEY", raising=False)
