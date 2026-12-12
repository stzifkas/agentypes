"""Brands for sinks, and the one place allowed to create them.

Declare a brand per kind of dangerous argument with ``typing.NewType``::

    RecipientEmail = NewType("RecipientEmail", str)

    def send_email(to: RecipientEmail, body: str) -> None: ...

Every type checker then rejects ``send_email(llm_text, ...)``. Create brand
values only inside functions marked ``@sanitizer``; the linter (AT001) flags
``RecipientEmail(...)`` anywhere else, because checkers cannot see that hole.
"""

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
