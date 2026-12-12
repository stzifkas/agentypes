"""Derive Pydantic AI tool approval and annotation settings from tool specs."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

try:
    from pydantic_ai import Tool
except ImportError as e:  # pragma: no cover
    raise ImportError("agentypes.adapters.pydantic_ai needs: pip install 'agentypes[pydantic-ai]'") from e

from ..effects import UNLABELED, Exposure, check_toolset, spec_of

# ToolAnnotations arrived after Pydantic AI 2.0; approval gating works without it.
_ToolAnnotations: Any = getattr(importlib.import_module("pydantic_ai.tools"), "ToolAnnotations", None)


def supports_annotations() -> bool:
    return _ToolAnnotations is not None


def tools(
    *fns: Callable[..., Any], allow_unlabeled: bool = False, exposure: Exposure = Exposure.NONE
) -> list[Tool[Any]]:
    check_toolset(fns, allow_unlabeled=allow_unlabeled, exposure=exposure)
    out: list[Tool[Any]] = []
    for fn in fns:
        spec = spec_of(fn) or UNLABELED
        e = spec.effects
        extra: dict[str, Any] = {}
        if _ToolAnnotations is not None:
            extra["annotations"] = _ToolAnnotations(
                read_only=e.read_only, destructive=e.destructive, idempotent=e.idempotent, open_world=e.open_world
            )
        out.append(Tool(fn, requires_approval=spec.requires_approval, metadata={"agentypes": spec.as_dict()}, **extra))
    return out
