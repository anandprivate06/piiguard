"""Public data types."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Span:
    """A raw detection produced by a detector before overlap resolution."""

    start: int
    end: int
    entity_type: str
    detector: str
    score: float


@dataclass(frozen=True)
class Finding:
    """A piece of PII that was found and replaced.

    ``start``/``end`` are offsets into the *original* text. ``value`` holds the
    original string: treat it as sensitive and avoid logging it.
    """

    entity_type: str
    start: int
    end: int
    value: str
    replacement: str
    detector: str
    score: float

    def to_dict(self, *, include_value: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "replacement": self.replacement,
            "detector": self.detector,
            "score": self.score,
        }
        if include_value:
            d["value"] = self.value
        return d


@dataclass(frozen=True)
class Result:
    """Output of :func:`pii_scrub.scrub`."""

    text: str
    findings: list[Finding] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return dict(Counter(f.entity_type for f in self.findings))

    def __str__(self) -> str:
        return self.text
