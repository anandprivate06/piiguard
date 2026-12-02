"""Optional person-name detection.

Two options, neither requires an ML dependency:

- :class:`NameListDetector` matches a user-supplied dictionary of names.
- :class:`NERCallbackDetector` wraps any callable that returns entity spans, so
  you can plug in spaCy, a transformer, or a remote service you trust.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, ClassVar

from .types import Span

NERCallback = Callable[[str], Iterable[tuple[int, int, str]]]


class NameListDetector:
    """Dictionary-based name matcher (whole words, longest match first)."""

    def __init__(
        self,
        names: Iterable[str],
        *,
        case_sensitive: bool = False,
        entity_type: str = "PERSON",
        name: str = "names.dictionary",
        score: float = 0.75,
    ) -> None:
        self.name = name
        self.entity_type = entity_type
        self.score = score
        cleaned = sorted({n.strip() for n in names if n.strip()}, key=len, reverse=True)
        self._pattern: re.Pattern[str] | None = None
        if cleaned:
            alternation = "|".join(
                r"\s+".join(re.escape(part) for part in n.split()) for n in cleaned
            )
            flags = 0 if case_sensitive else re.IGNORECASE
            self._pattern = re.compile(rf"(?<!\w)(?:{alternation})(?!\w)", flags)

    @classmethod
    def from_file(cls, path: str | Path, **kwargs: Any) -> NameListDetector:
        """One name per line; blank lines and lines starting with ``#`` are ignored."""
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        return cls((ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")), **kwargs)

    def find(self, text: str) -> Iterator[Span]:
        if self._pattern is None:
            return
        for m in self._pattern.finditer(text):
            yield Span(m.start(), m.end(), self.entity_type, self.name, self.score)


class NERCallbackDetector:
    """Adapts an external NER function to the detector interface.

    ``callback(text)`` must return ``(start, end, label)`` tuples. Labels are
    mapped through ``label_map`` (default: PERSON/PER -> PERSON); unmapped labels
    are ignored.
    """

    DEFAULT_LABELS: ClassVar[dict[str, str]] = {"PERSON": "PERSON", "PER": "PERSON"}

    def __init__(
        self,
        callback: NERCallback,
        *,
        label_map: dict[str, str] | None = None,
        name: str = "names.ner",
        score: float = 0.7,
    ) -> None:
        self.callback = callback
        self.label_map = dict(label_map or self.DEFAULT_LABELS)
        self.name = name
        self.entity_type = "PERSON"
        self.score = score

    def find(self, text: str) -> Iterator[Span]:
        n = len(text)
        for start, end, label in self.callback(text):
            mapped = self.label_map.get(label)
            if mapped is None:
                continue
            if not (0 <= start < end <= n):
                raise ValueError(f"NER callback returned out-of-range span {(start, end)}")
            yield Span(start, end, mapped, self.name, self.score)


def spacy_callback(nlp: Any) -> NERCallback:
    """Build a callback from a loaded spaCy pipeline (``spacy.load(...)``).

    spaCy is not imported here; any object with ``nlp(text).ents`` items exposing
    ``start_char``, ``end_char`` and ``label_`` works.
    """

    def _cb(text: str) -> list[tuple[int, int, str]]:
        doc = nlp(text)
        return [(e.start_char, e.end_char, e.label_) for e in doc.ents]

    return _cb
