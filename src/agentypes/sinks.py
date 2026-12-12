"""Mark sanitizer functions that may construct NewType brands."""

from __future__ import annotations

from collections.abc import Callable
from typing import ParamSpec, TypeVar

__all__ = ["sanitizer"]

P = ParamSpec("P")
R = TypeVar("R")


def sanitizer(fn: Callable[P, R]) -> Callable[P, R]:
    """Mark a function as allowed to mint brand values. No runtime effect."""
    setattr(fn, "__agentypes_sanitizer__", True)  # noqa: B010 - typed callables have no such attribute
    return fn
