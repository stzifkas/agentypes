"""Close the ``Any`` hole at the model boundary.

Every SDK hands tool-call arguments over loosely typed: OpenAI as a JSON
``str``, LangChain as ``dict[str, Any]``, Anthropic as ``dict[str, object]``.
``json.loads`` returns ``Any``, and ``Any`` switches type checking off for
everything downstream, brands included. Parse into a pydantic model instead:
fields come out as plain ``str``/``int``, which cannot reach a branded sink.
"""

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
