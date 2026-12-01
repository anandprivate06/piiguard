"""Detector packs. Importing this module registers the built-in packs."""

from __future__ import annotations

from .base import Pack, get_pack, list_packs, register_pack
from .core import CORE_PACK
from .eu import EU_PACK
from .india import INDIA_PACK
from .us import US_PACK

BUILTIN_PACKS = (CORE_PACK, INDIA_PACK, US_PACK, EU_PACK)

for _pack in BUILTIN_PACKS:
    register_pack(_pack, replace=True)

__all__ = ["BUILTIN_PACKS", "Pack", "get_pack", "list_packs", "register_pack"]
