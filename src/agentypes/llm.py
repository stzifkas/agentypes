"""Parse model tool arguments into a typed Pydantic model."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from pydantic import BaseModel

M = TypeVar("M", bound="BaseModel")

__all__ = ["parse_args"]


def parse_args(raw: str | Mapping[str, object], model: type[M]) -> M:
    if isinstance(raw, str):
        return model.model_validate_json(raw)
    return model.model_validate(dict(raw))
