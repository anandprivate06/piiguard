"""Pack type and registry.

A *pack* is a named list of detectors. Built-in packs are ``core``, ``in``,
``us`` and ``eu``. Third-party packages can add packs either at runtime via
:func:`register_pack` or by exposing an entry point in the ``pii_scrub.packs``
group that resolves to a :class:`Pack` instance (or a zero-argument callable
returning one).
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass, field

from ..detectors import Detector


@dataclass
class Pack:
    name: str
    detectors: Sequence[Detector]
    description: str = ""
    aliases: tuple[str, ...] = field(default_factory=tuple)


_REGISTRY: dict[str, Pack] = {}
_ALIASES: dict[str, str] = {}
_LOCK = threading.Lock()
_ENTRY_POINTS_LOADED = False


def register_pack(pack: Pack, *, replace: bool = False) -> None:
    """Register a pack so it can be referenced by name in ``scrub(packs=[...])``."""
    with _LOCK:
        key = pack.name.lower()
        if key in _REGISTRY and not replace:
            raise ValueError(f"pack {pack.name!r} is already registered")
        _REGISTRY[key] = pack
        for alias in pack.aliases:
            _ALIASES[alias.lower()] = key


def _load_entry_points() -> None:
    global _ENTRY_POINTS_LOADED
    if _ENTRY_POINTS_LOADED:
        return
    _ENTRY_POINTS_LOADED = True
    from importlib.metadata import entry_points

    for ep in entry_points(group="pii_scrub.packs"):
        obj = ep.load()
        pack = obj() if callable(obj) and not isinstance(obj, Pack) else obj
        if not isinstance(pack, Pack):
            raise TypeError(f"entry point {ep.name!r} did not provide a Pack")
        if pack.name.lower() not in _REGISTRY:
            register_pack(pack)


def get_pack(name: str) -> Pack:
    _load_entry_points()
    key = name.lower()
    key = _ALIASES.get(key, key)
    try:
        return _REGISTRY[key]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"unknown pack {name!r}; known packs: {known}") from None


def list_packs() -> list[Pack]:
    _load_entry_points()
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]
