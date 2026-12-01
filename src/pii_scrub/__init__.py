"""pii-scrub: fast, local PII redaction for text before it goes to an LLM."""

from __future__ import annotations

from .detectors import Detector, RegexDetector
from .engine import MODES, Scrubber, resolve_overlaps, scrub
from .names import NameListDetector, NERCallbackDetector, spacy_callback
from .packs import Pack, get_pack, list_packs, register_pack
from .types import Finding, Result, Span
from .vault import FileVault, MemoryVault, restore

__version__ = "0.1.0"

__all__ = [
    "MODES",
    "Detector",
    "FileVault",
    "Finding",
    "MemoryVault",
    "NERCallbackDetector",
    "NameListDetector",
    "Pack",
    "RegexDetector",
    "Result",
    "Scrubber",
    "Span",
    "__version__",
    "get_pack",
    "list_packs",
    "register_pack",
    "resolve_overlaps",
    "restore",
    "scrub",
    "spacy_callback",
]
