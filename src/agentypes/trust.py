"""Untrusted text: content that someone other than you controls.

Plain ``str`` is already "unknown provenance" and cannot reach a sink that
requires a brand. ``Untrusted`` is stricter: it is not a ``str`` at all, so it
cannot be concatenated, formatted, logged by accident or passed where ``str``
is expected. Wrap third-party content in it at the edge (tool results, fetched
pages, emails, retrieved chunks, model output you feed back into a prompt).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, LiteralString, TypeVar, final

__all__ = ["Source", "Untrusted", "allow"]

Source = Literal["user", "model", "tool", "web", "email", "retrieval", "file", "other"]

T = TypeVar("T")


@final
class Untrusted:
    __slots__ = ("_text", "source")

    def __init__(self, text: str, *, source: Source) -> None:
        if not isinstance(text, str):
            raise TypeError("Untrusted wraps str")
        self._text = text
        self.source: Source = source

    def __str__(self) -> str:
        raise TypeError(
            "Untrusted text cannot become str implicitly. Put it in a Prompt data "
            "slot, map it with allow(), or call .unsafe_text(reason=...)."
        )

    def __format__(self, format_spec: str) -> str:
        raise TypeError("Untrusted text cannot be formatted into a string (f-string, .format).")

    def __repr__(self) -> str:
        return f"Untrusted(source={self.source!r}, {len(self._text)} chars)"

    def __len__(self) -> int:
        return len(self._text)

    def choose(self, allowed: Mapping[str, T]) -> T | None:
        """Return the value YOU mapped to this text, or None. The result comes
        from your mapping, never from the untrusted text itself."""
        return allowed.get(self._text.strip())

    def unsafe_text(self, reason: LiteralString) -> str:
        """Deliberate, greppable exit (rendering, storage). The linter lists every call."""
        return self._text


def allow(value: str | Untrusted, allowed: Mapping[str, T]) -> T | None:
    """Allowlist lookup for both plain and untrusted text."""
    key = value._text if isinstance(value, Untrusted) else value  # pyright: ignore[reportPrivateUsage]
    return allowed.get(key.strip())


def _reveal(value: Untrusted) -> str:  # pyright: ignore[reportUnusedFunction]
    """Package-internal access for Prompt/fence."""
    return value._text  # pyright: ignore[reportPrivateUsage]
