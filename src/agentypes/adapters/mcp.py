"""MCP: publish your tools' effects as ToolAnnotations, and read remote ones.

Annotations from a server you do not trust are ignored (the spec says hints
from untrusted servers must not be relied on), which leaves MCP's worst-case
defaults in force. Works with MCP Python SDK 1.x (camelCase fields) and 2.x
(snake_case fields with camelCase aliases).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

try:
    from mcp.types import ToolAnnotations
except ImportError as e:  # pragma: no cover
    raise ImportError("agentypes.adapters.mcp needs: pip install 'agentypes[mcp]'") from e

from ..effects import UNKNOWN, Effects, spec_of

_FIELDS = (
    ("read_only", "read_only_hint", "readOnlyHint"),
    ("destructive", "destructive_hint", "destructiveHint"),
    ("idempotent", "idempotent_hint", "idempotentHint"),
    ("open_world", "open_world_hint", "openWorldHint"),
)


def tool_annotations(fn: Callable[..., Any]) -> ToolAnnotations:
    spec = spec_of(fn)
    e = spec.effects if spec else UNKNOWN
    return ToolAnnotations.model_validate({camel: getattr(e, ours) for ours, _, camel in _FIELDS})


def effects_from(ann: ToolAnnotations | None, *, trusted_server: bool) -> Effects:
    if ann is None or not trusted_server:
        return UNKNOWN
    values: dict[str, bool] = {}
    for ours, snake, camel in _FIELDS:
        hint = getattr(ann, snake, None)
        if hint is None:
            hint = getattr(ann, camel, None)
        values[ours] = bool(hint) if hint is not None else getattr(UNKNOWN, ours)
    return Effects(**values)


def hint(ann: ToolAnnotations, name: str) -> bool | None:
    """Read a hint by its snake_case name on either SDK generation."""
    for _, snake, camel in _FIELDS:
        if snake == name:
            value = getattr(ann, snake, None)
            return value if value is not None else getattr(ann, camel, None)
    raise KeyError(name)
