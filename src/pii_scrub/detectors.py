"""Detector interface and the regex-based detector used by all built-in packs."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .types import Span

Validator = Callable[[str], bool]


@runtime_checkable
class Detector(Protocol):
    """Anything with a ``name``, an ``entity_type`` and a ``find(text)`` method.

    ``find`` yields :class:`~pii_scrub.types.Span` objects. Detectors must be
    side-effect free and safe to call from multiple threads.
    """

    name: str
    entity_type: str

    def find(self, text: str) -> Iterator[Span]: ...


@dataclass
class RegexDetector:
    """Regex candidate match + optional validator + optional context requirement.

    - ``pattern`` is compiled once at construction time.
    - If the pattern has a named group ``value``, only that group is reported.
    - ``validator`` receives the reported value and can reject it (checksums etc).
    - ``context`` is a pattern searched in a window around the match. When
      ``context_required`` is true the match is dropped without context; otherwise
      context only raises the score by ``context_boost``.
    """

    name: str
    entity_type: str
    pattern: str | re.Pattern[str]
    score: float = 0.8
    validator: Validator | None = None
    context: str | re.Pattern[str] | None = None
    context_required: bool = False
    context_window: int = 40
    context_boost: float = 0.1
    flags: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.pattern, str):
            self.pattern = re.compile(self.pattern, self.flags)
        if isinstance(self.context, str):
            self.context = re.compile(self.context, re.IGNORECASE)
        if self.context_required and self.context is None:
            raise ValueError(f"{self.name}: context_required needs a context pattern")

    def _has_context(self, text: str, start: int, end: int) -> bool:
        assert isinstance(self.context, re.Pattern)
        lo = max(0, start - self.context_window)
        hi = min(len(text), end + self.context_window // 2)
        return self.context.search(text[lo:start]) is not None or (
            self.context.search(text[end:hi]) is not None
        )

    def find(self, text: str) -> Iterator[Span]:
        assert isinstance(self.pattern, re.Pattern)
        has_value_group = "value" in self.pattern.groupindex
        for m in self.pattern.finditer(text):
            if has_value_group:
                start, end = m.span("value")
                if start < 0:
                    continue
            else:
                start, end = m.span()
            if start == end:
                continue
            value = text[start:end]
            if self.validator is not None and not self.validator(value):
                continue
            score = self.score
            if self.context is not None:
                if self._has_context(text, start, end):
                    score = min(1.0, score + self.context_boost)
                elif self.context_required:
                    continue
            yield Span(start, end, self.entity_type, self.name, score)
