"""The scrubbing engine: run detectors, resolve overlaps, replace."""

from __future__ import annotations

import bisect
import hashlib
import hmac
import os
import secrets
from collections.abc import Collection, Iterable, Sequence
from typing import Literal

from .detectors import Detector
from .fake import fake_value
from .names import NameListDetector, NERCallback, NERCallbackDetector
from .packs import get_pack, list_packs
from .types import Finding, Result, Span
from .vault import MemoryVault

Mode = Literal["mask", "hash", "fake", "tokenize"]
MODES: tuple[str, ...] = ("mask", "hash", "fake", "tokenize")
KEY_ENV = "PII_SCRUB_KEY"


def _as_bytes(key: str | bytes) -> bytes:
    return key.encode("utf-8") if isinstance(key, str) else key


def resolve_overlaps(spans: Iterable[Span]) -> list[Span]:
    """Greedy selection: highest score first, then longest, then leftmost.

    Returns non-overlapping spans sorted by start offset.
    """
    ordered = sorted(spans, key=lambda s: (-s.score, -(s.end - s.start), s.start))
    starts: list[int] = []
    chosen: list[Span] = []
    for s in ordered:
        i = bisect.bisect_right(starts, s.start)
        if i > 0 and chosen[i - 1].end > s.start:
            continue
        if i < len(chosen) and chosen[i].start < s.end:
            continue
        starts.insert(i, s.start)
        chosen.insert(i, s)
    return chosen


class Scrubber:
    """Reusable scrubber. Build once, call :meth:`scrub` many times (thread-safe).

    Args:
        packs: pack names (``"in"``, ``"us"``, ``"eu"`` or registered plugins).
            ``None`` means every registered pack. The ``core`` pack is always
            included unless ``include_core=False``.
        mode: ``mask`` | ``hash`` | ``fake`` | ``tokenize``.
        key: secret for ``hash`` (required) and ``fake`` (optional; random per
            instance if omitted). Falls back to the ``PII_SCRUB_KEY`` env var.
        salt: extra salt mixed into hashes (e.g. per-tenant).
        vault: vault used by ``tokenize`` mode (default: a new MemoryVault).
        detectors: extra detector objects to run.
        names: iterable of names for dictionary-based PERSON detection.
        ner: callback ``text -> [(start, end, label)]`` for model-based names.
        types: only report these entity types.
        exclude_types: never report these entity types.
        allow: exact values that must never be redacted (e.g. your support email).
        min_score: drop detections below this score.
    """

    def __init__(
        self,
        packs: Sequence[str] | None = None,
        *,
        mode: Mode | str = "mask",
        key: str | bytes | None = None,
        salt: str | bytes = b"",
        vault: MemoryVault | None = None,
        detectors: Iterable[Detector] = (),
        names: Iterable[str] | None = None,
        ner: NERCallback | None = None,
        include_core: bool = True,
        types: Collection[str] | None = None,
        exclude_types: Collection[str] = (),
        allow: Collection[str] = (),
        min_score: float = 0.0,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {', '.join(MODES)}")
        self.mode = mode
        if key is None:
            env_key = os.environ.get(KEY_ENV)
            key = env_key if env_key else None
        if mode == "hash" and key is None:
            raise ValueError(
                f"hash mode needs a secret key: pass key=... or set the {KEY_ENV} env var"
            )
        self._key = _as_bytes(key) if key is not None else secrets.token_bytes(32)
        self._salt = _as_bytes(salt)
        self.vault = vault if vault is not None else MemoryVault()

        pack_objs = list_packs() if packs is None else [get_pack(p) for p in packs]
        if include_core and all(p.name != "core" for p in pack_objs):
            pack_objs.insert(0, get_pack("core"))
        if not include_core:
            pack_objs = [p for p in pack_objs if p.name != "core"]
        self.packs = [p.name for p in pack_objs]

        dets: list[Detector] = [d for p in pack_objs for d in p.detectors]
        if names is not None:
            dets.append(NameListDetector(names))
        if ner is not None:
            dets.append(NERCallbackDetector(ner))
        dets.extend(detectors)
        self.detectors = dets
        self.types = {t.upper() for t in types} if types is not None else None
        self.exclude_types = {t.upper() for t in exclude_types}
        self.allow = frozenset(allow)
        self.min_score = min_score

    # ------------------------------------------------------------------ detection
    def detect(self, text: str) -> list[Span]:
        """Return the non-overlapping spans that would be replaced."""
        spans: list[Span] = []
        for det in self.detectors:
            for s in det.find(text):
                if s.score < self.min_score:
                    continue
                if self.types is not None and s.entity_type not in self.types:
                    continue
                if s.entity_type in self.exclude_types:
                    continue
                if text[s.start : s.end] in self.allow:
                    continue
                spans.append(s)
        return resolve_overlaps(spans)

    # ------------------------------------------------------------------ replacement
    def _hash(self, entity_type: str, value: str) -> str:
        msg = self._salt + b"\x00" + entity_type.encode() + b"\x00" + value.encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:12]
        return f"[{entity_type}:{digest}]"

    def scrub(self, text: str) -> Result:
        spans = self.detect(text)
        if not spans:
            return Result(text=text, findings=[])
        mask_ids: dict[tuple[str, str], str] = {}
        mask_counts: dict[str, int] = {}
        pieces: list[str] = []
        findings: list[Finding] = []
        pos = 0
        for s in spans:
            value = text[s.start : s.end]
            if self.mode == "mask":
                k = (s.entity_type, value)
                rep = mask_ids.get(k)
                if rep is None:
                    n = mask_counts.get(s.entity_type, 0) + 1
                    mask_counts[s.entity_type] = n
                    rep = mask_ids[k] = f"[{s.entity_type}_{n}]"
            elif self.mode == "hash":
                rep = self._hash(s.entity_type, value)
            elif self.mode == "fake":
                rep = fake_value(s.entity_type, value, self._key)
            else:
                rep = self.vault.token_for(s.entity_type, value)
            pieces.append(text[pos : s.start])
            pieces.append(rep)
            pos = s.end
            findings.append(Finding(s.entity_type, s.start, s.end, value, rep, s.detector, s.score))
        pieces.append(text[pos:])
        return Result(text="".join(pieces), findings=findings)


def scrub(
    text: str,
    packs: Sequence[str] | None = None,
    mode: Mode | str = "mask",
    **kwargs: object,
) -> Result:
    """One-shot convenience wrapper around :class:`Scrubber`.

    For repeated calls (and for ``tokenize`` with a shared vault) build a
    :class:`Scrubber` once and reuse it.
    """
    return Scrubber(packs, mode=mode, **kwargs).scrub(text)  # type: ignore[arg-type]
