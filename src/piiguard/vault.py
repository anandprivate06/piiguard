"""Token vaults for reversible tokenisation.

A vault maps tokens such as ``[EMAIL_1]`` to the original values. The same
original value always gets the same token within one vault, so an LLM sees
consistent placeholders across a conversation.

Vaults hold the original PII in plain text. Keep them in memory where possible;
the file vault writes JSON with ``0600`` permissions but does not encrypt it.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

TOKEN_RE = re.compile(r"\[([A-Z][A-Z0-9_]*?)_(\d+)\]")


class MemoryVault:
    """In-process vault. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_token: dict[str, tuple[str, str]] = {}
        self._by_value: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}

    def token_for(self, entity_type: str, value: str) -> str:
        with self._lock:
            key = (entity_type, value)
            existing = self._by_value.get(key)
            if existing is not None:
                return existing
            n = self._counters.get(entity_type, 0) + 1
            self._counters[entity_type] = n
            token = f"[{entity_type}_{n}]"
            self._by_token[token] = key
            self._by_value[key] = token
            self._changed()
            return token

    def lookup(self, token: str) -> str | None:
        with self._lock:
            entry = self._by_token.get(token)
            return entry[1] if entry else None

    def __len__(self) -> int:
        return len(self._by_token)

    def __contains__(self, token: object) -> bool:
        return token in self._by_token

    def clear(self) -> None:
        with self._lock:
            self._by_token.clear()
            self._by_value.clear()
            self._counters.clear()
            self._changed()

    def _changed(self) -> None:
        """Hook for persistent subclasses."""

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": 1,
                "counters": dict(self._counters),
                "tokens": {t: {"type": k[0], "value": k[1]} for t, k in self._by_token.items()},
            }

    def _load_dict(self, data: dict[str, Any]) -> None:
        if data.get("version") != 1:
            raise ValueError("unsupported vault format version")
        counters = data.get("counters", {})
        tokens = data.get("tokens", {})
        if not isinstance(counters, dict) or not isinstance(tokens, dict):
            raise ValueError("malformed vault file")
        self._counters = {str(k): int(v) for k, v in counters.items()}
        for token, entry in tokens.items():
            if not TOKEN_RE.fullmatch(token):
                raise ValueError(f"malformed token in vault: {token!r}")
            key = (str(entry["type"]), str(entry["value"]))
            self._by_token[token] = key
            self._by_value[key] = token


class FileVault(MemoryVault):
    """Vault persisted to a JSON file after every new token (atomic replace, mode 0600)."""

    def __init__(self, path: str | os.PathLike[str], *, autosave: bool = True) -> None:
        super().__init__()
        self.path = Path(path)
        self.autosave = autosave
        self._loading = False
        if self.path.exists():
            self._loading = True
            try:
                self._load_dict(json.loads(self.path.read_text(encoding="utf-8")))
            finally:
                self._loading = False

    def _changed(self) -> None:
        if self.autosave and not self._loading:
            self.save()

    def save(self) -> None:
        with self._lock:
            payload = json.dumps(self.to_dict(), ensure_ascii=False, indent=1)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".vault-", dir=self.path.parent)
            try:
                if hasattr(os, "fchmod"):  # POSIX only
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                os.replace(tmp, self.path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise


Vault = MemoryVault


def restore(text: str, vault: MemoryVault) -> str:
    """Replace every known token in ``text`` (e.g. an LLM response) with its original value.

    Unknown tokens are left untouched.
    """

    def _sub(m: re.Match[str]) -> str:
        original = vault.lookup(m.group(0))
        return original if original is not None else m.group(0)

    return TOKEN_RE.sub(_sub, text)
